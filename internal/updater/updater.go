// Package updater orchestrates a single container update with image-level
// rollback. The flow:
//
//  1. Pull the new image.
//  2. Inspect the running container (full Config + HostConfig + Networks).
//  3. Stop the running container.
//  4. Rename it to "<name>-bulwark-old" so it survives recreate.
//  5. Create a new container with the same config but the new image.
//  6. Start the new container.
//  7. Wait for health check to pass within HealthTimeout (or for a grace
//     period if no HEALTHCHECK is configured).
//  8. On health success: remove the old container.
//  9. On health failure: stop and remove the new container, restore the
//     data snapshot, rename the old back to its original name, start it.
//
// Every attempt ends in exactly one Outcome. A rollback is reported as
// OutcomeRolledBack only when every step of it succeeded; anything less is
// OutcomeRollbackFailed, and the old container is never started on data
// whose restore failed. A failed stop or rename restarts the old container
// and reports OutcomeStopFailedRestored once it is confirmed running.
//
// Snapshots, hooks, and Compose-aware multi-container coordination are
// out of scope for this package — they layer on top via callers.
package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

// DockerClient is the subset of *docker.Client the updater drives. The
// interface mirrors the methods we use, so tests can stub them.
type DockerClient interface {
	PullImage(ctx context.Context, ref string) error
	InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error)
	InspectImage(ctx context.Context, idOrRef string) (*docker.ImageInspect, error)
	StopContainer(ctx context.Context, id string, timeoutSec int) error
	StartContainer(ctx context.Context, id string) error
	RemoveContainer(ctx context.Context, id string, force bool) error
	RenameContainer(ctx context.Context, id, newName string) error
	CreateContainer(ctx context.Context, name string, cfg docker.CreateContainerConfig) (string, error)
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
	RemoveImage(ctx context.Context, id string) error
}

// Updater applies a single container update with health-verified rollback.
type Updater struct {
	Docker DockerClient
	Logger *slog.Logger

	// Snapshots, when set, takes a filesystem snapshot of SnapshotTarget
	// before the recreate dance. On health failure the snapshot is
	// restored before the container-level rollback finishes; on success
	// the snapshot is destroyed. Setting Snapshots without setting
	// SnapshotTarget on an Apply call is a no-op for that call.
	Snapshots snapshot.Backend

	// MountTable drives auto-inference of a snapshot target
	// (InferSnapshotTarget) and its re-checks for an apply with
	// ApplyOptions.SnapshotInferred. nil makes every inference refuse.
	MountTable *detect.MountTable

	// Hooks runs lifecycle hook scripts. nil means use the default
	// hooks.ExecRunner. Tests inject hooks.FakeRunner.
	Hooks hooks.Runner

	// HealthTimeout is the upper bound on how long we wait for the new
	// container to become healthy. Zero means use the default (120s).
	HealthTimeout time.Duration

	// StabilityWindow is how long a container WITHOUT a HEALTHCHECK must
	// stay Running, with no restart, to count as healthy
	// (health.stability_window). Zero means the default (60s).
	StabilityWindow time.Duration

	// Retention, when set, records the pre-update snapshot of a
	// successful update instead of destroying it; PruneRetainedSnapshots
	// destroys it once SnapshotRetention has elapsed and a later
	// successful cycle has run. nil keeps the old behaviour (destroy at
	// once).
	Retention RetentionStorer

	// ImageCleanup, when set, records the image each successful update
	// superseded (and pins the image behind a kept snapshot) so
	// CleanupSupersededImages can remove old images later. Set on every
	// --apply run with a data dir; nil without one.
	ImageCleanup ImageCleanupStorer

	// ImageCleanupSweep is cleanup.images: only then may the caller run
	// CleanupSupersededImages. Recording superseded images and pins happens
	// whenever ImageCleanup is set, so enabling the sweep later finds
	// complete records.
	ImageCleanupSweep bool

	// SnapshotRetention is the minimum age of a retained snapshot before
	// PruneRetainedSnapshots may destroy it (snapshots.retention). Zero
	// means the next successful cycle.
	SnapshotRetention time.Duration

	// HealthThreshold is the number of consecutive healthy polls required
	// before the new container is declared up (health.threshold). Zero or
	// one means the first healthy report is enough.
	HealthThreshold int

	// HealthInterval is the polling cadence for health checks. Defaults
	// to 2 seconds.
	HealthInterval time.Duration

	// StartupGrace is how long we wait before the first health check, to
	// give the container time to begin its startup probe. Defaults to 5s.
	StartupGrace time.Duration

	// StopTimeoutSec is passed to the Docker engine when stopping
	// containers. Zero means "use the engine default" (typically 10s).
	StopTimeoutSec int

	// Now is overrideable for deterministic tests.
	Now func() time.Time

	// stopSettle overrides how long recovery waits for a stop that failed
	// client-side to finish daemon-side. Zero computes it from the stop
	// grace period. Tests only.
	stopSettle time.Duration

	// procRoot overrides /proc when reading bulwark's own network namespace
	// owner (netnsOwnerID). Tests only.
	procRoot string

	// Verify, when non-nil, runs a supply-chain verification of the target image
	// BEFORE the pull step (verify-before-pull, the verify-before-pull design). A block verdict aborts
	// the update — the image is never pulled onto the host, and no side-effecting
	// step (pre-update hook, snapshot, recreate) runs. nil disables it (default;
	// no behaviour change).
	Verify Verifier

	// Journal, when set, records each update in flight so startup recovery
	// (Recover) can finish or undo one a crash interrupted. An update whose
	// first journal write fails is not started. nil disables journaling;
	// recovery then only restores leftovers it can prove are safe.
	Journal Journal

	// LockPath, when set, is a file the apply lock also takes an exclusive
	// flock on, so two bulwark processes sharing a data directory never
	// update at the same time. The process-wide lock applies regardless.
	LockPath string

	// SelfID is the ID of the container bulwark itself runs in, when it
	// runs in one. The updater refuses to update it: stopping it would kill
	// the update half way. Empty disables the check.
	SelfID string
}

// RestartPolicyUpdater is implemented by a DockerClient that can change a
// container's restart policy (*docker.Client does). The updater clears the
// old container's policy while it is out of service, so a daemon or host
// restart mid-update cannot start it beside its replacement or on data that
// was not restored. A client without it skips that step silently (test
// doubles only; *docker.Client has it).
type RestartPolicyUpdater interface {
	UpdateRestartPolicy(ctx context.Context, id string, p docker.RestartPolicy) error
}

// Outcome is the single, truthful result class of one update attempt.
// Callers must treat every Outcome other than OutcomeApplied as a failure;
// only OutcomeApplied and OutcomeRolledBack leave the container in a known
// good state.
type Outcome string

const (
	// OutcomeApplied: the new container is running and passed health.
	OutcomeApplied Outcome = "applied"
	// OutcomeFailed: the attempt stopped before any container was touched
	// (inspect, verify, pre-update hook, pull or snapshot failed). Nothing
	// needed undoing.
	OutcomeFailed Outcome = "failed"
	// OutcomeRolledBack: the new container failed and every rollback step
	// succeeded: new container removed, data snapshot (if any) restored,
	// old container renamed back and confirmed running.
	OutcomeRolledBack Outcome = "rolled_back"
	// OutcomeRollbackFailed: a recovery step failed. The service may be
	// down, running under its preserved name, or deliberately left stopped
	// because its data could not be restored. Needs a human.
	OutcomeRollbackFailed Outcome = "rollback_failed"
	// OutcomeStopFailedRestored: stopping or renaming the old container
	// failed before the new one was created; the old container was
	// restarted and confirmed running. The update did not happen.
	OutcomeStopFailedRestored Outcome = "stop_failed_restored"
)

// ErrRollbackFailed is wrapped into Result.Err whenever Outcome is
// OutcomeRollbackFailed, so callers can test for it with errors.Is.
var ErrRollbackFailed = errors.New("rollback failed")

// RestoreTimeouter is implemented by a snapshot.Backend that knows how long
// its Restore may legitimately take (a restic restore of a large tree takes
// far longer than a ZFS rollback). The updater gives the restore that long
// on a deadline of its own, separate from the container steps of the
// rollback. Backends that do not implement it get DefaultRestoreTimeout.
type RestoreTimeouter interface {
	RestoreTimeout() time.Duration
}

// DefaultRestoreTimeout bounds a data restore whose backend declares no
// timeout of its own. It is generous on purpose: killing a restore part way
// leaves the data half restored, which is worse than waiting.
const DefaultRestoreTimeout = 2 * time.Hour

// recoveryTimeout bounds each group of container steps taken to recover
// from a failure (restart after a failed stop, the container half of a
// rollback, the rollback hook). It runs on a fresh context, so a cancelled
// caller context cannot strand the service mid-recovery.
const recoveryTimeout = 60 * time.Second

// Verifier is the trust-engine surface the updater consumes to gate a pull before
// it happens. It is satisfied by *verify.Gate.
type Verifier interface {
	Evaluate(ctx context.Context, in verify.Input) verify.Verdict
}

// Result describes the outcome of one update attempt.
type Result struct {
	OldContainerID string
	NewContainerID string
	OldImage       string
	NewImage       string
	HealthStatus   docker.HealthStatus

	// Outcome is the authoritative result class; see the Outcome constants.
	Outcome Outcome

	// RolledBack is true only for OutcomeRolledBack: the rollback completed
	// cleanly. A rollback that was attempted but failed is
	// OutcomeRollbackFailed with RolledBack false.
	RolledBack bool

	// SnapshotID is the ID of the pre-update filesystem snapshot, when
	// one was taken. On success it has been destroyed; on rollback it has
	// been restored (or, for OutcomeRollbackFailed, kept for a manual
	// restore). With a Retention store a successful update's snapshot is
	// kept instead (SnapshotRetained). Always empty when no Snapshots backend was active or
	// no SnapshotTarget was supplied.
	SnapshotID string

	// SnapshotRetained is true when the snapshot of a successful update
	// was recorded for retention rather than destroyed.
	SnapshotRetained bool

	// SnapshotDestroyed is true once SnapshotID has been destroyed (an
	// aborted update, or one that never reached the new container). A
	// destroyed snapshot needs no image kept for it, so image cleanup does
	// not pin one.
	SnapshotDestroyed bool

	// VerifyDecision is the verify-before-pull verdict (the verify-before-pull design) when a Verifier
	// was configured; empty otherwise. VerifyBlocked is true when the pull was
	// refused because the target failed a block-mode trust axis, or could not be
	// verified (an unpinned target with a verifier configured).
	VerifyDecision verify.Decision
	VerifyBlocked  bool
	// VerifyBreakGlass is true when a block-mode trust failure was overridden
	// by a valid, audited break-glass label at the verify-before-pull step.
	VerifyBreakGlass bool

	// DependentsBlocked is true when the update was refused because the
	// containers sharing this one's network namespace could not be verified
	// (ErrDependentsUnverifiable). Nothing was touched.
	DependentsBlocked bool
	// Dependents lists the shared-network dependents recreated onto the new
	// container; set only when the update was applied.
	Dependents []DependentResult
	// Warnings are non-fatal conditions the operator should act on.
	Warnings []string

	// PreUpdateHookRan is true once the pre-update hook was started: from
	// then on an aborted update may have left the hook's side effects.
	PreUpdateHookRan bool

	Err error
}

// ApplyOptions controls the Apply flow per call. Most fields are optional —
// a zero ApplyOptions still produces a reasonable update.
type ApplyOptions struct {
	// SnapshotTarget tells the configured snapshot backend what to snap.
	// Zero string means "no snapshot for this update". Backends interpret
	// this string in their own terms (ZFS dataset, Btrfs subvolume path,
	// etc.).
	SnapshotTarget string

	// SnapshotLabel is a free-form label embedded in the snapshot name,
	// useful when listing snapshots later. Defaults to the container name.
	SnapshotLabel string

	// PreUpdateHook, PostUpdateHook, RollbackHook are paths to executable
	// scripts on the host. Empty paths disable the corresponding hook.
	// Pre-update failure aborts the update; post-update and rollback
	// failures are logged but non-fatal.
	PreUpdateHook  string
	PostUpdateHook string
	RollbackHook   string

	// SnapshotInferred marks SnapshotTarget as auto-inferred (by
	// InferSnapshotTarget, for a bulwark.snapshot.auto container) rather
	// than set by the operator. The updater then re-runs the inference,
	// including the shared-dataset check, right before the snapshot is
	// taken; a different or refused result aborts the update.
	SnapshotInferred bool

	// Labels are the target container's labels, forwarded to the
	// verify-before-pull trust gate so a label-driven break-glass override is
	// honored consistently with the deploy-time gate. nil == no labels, so no
	// override is reachable.
	Labels map[string]string

	// DropLabels are label keys removed from the recreated container's
	// config: the bulwark.* labels the old image baked in (scanner
	// Result.ImageBakedLabels). Without this, Docker's merged inspect Config
	// would carry them forward as explicit labels that no longer match the
	// new image and so would look operator-set on the next scan.
	DropLabels []string

	// HealthTimeout, when positive, replaces Updater.HealthTimeout for this
	// apply only (the bulwark.health.timeout label).
	HealthTimeout time.Duration
}

// ApplyWithOptions runs the full update pipeline with the specified options.
// The returned Result is always non-zero — Err is set when the update was
// not successful (whether or not rollback succeeded).
func (u *Updater) ApplyWithOptions(ctx context.Context, containerID, targetImage string, opts ApplyOptions) (res Result) {
	logger := u.Logger
	if logger == nil {
		logger = slog.Default()
	}
	hookRunner := u.Hooks
	if hookRunner == nil {
		hookRunner = hooks.ExecRunner{}
	}
	res = Result{NewImage: targetImage, Outcome: OutcomeFailed}

	// A per-container bulwark.health.timeout that cannot succeed under the
	// daemon's health interval/threshold/grace would guarantee a rollback
	// after the pull and recreate. Refuse up front, before any side effect.
	if err := u.checkHealthTimeoutOverride(opts.HealthTimeout); err != nil {
		res.Err = err
		return res
	}

	// --- 0. One update at a time, process-wide (and across processes
	// sharing LockPath). Waiting gives up with ctx, before any side effect.
	unlock, err := u.lockApply(ctx)
	if err != nil {
		res.Err = err
		return res
	}
	defer unlock()

	// --- 2. Inspect first (we need OldImage for the pre-update hook) ------
	insp, err := u.Docker.InspectContainer(ctx, containerID)
	if err != nil {
		res.Err = fmt.Errorf("inspect: %w", err)
		return res
	}
	if insp != nil && u.SelfID != "" && insp.ID == u.SelfID {
		res.Err = errors.New("refusing to update bulwark's own container: stopping it would kill the update half way; update it by hand (docker compose pull && docker compose up -d)")
		return res
	}
	if insp == nil {
		res.Err = errors.New("inspect: container not found")
		return res
	}
	res.OldContainerID = insp.ID
	res.OldImage = insp.ImageRef
	originalName := insp.NameWithoutSlash()
	if originalName == "" {
		res.Err = errors.New("inspect: container has no name")
		return res
	}
	// Registered BEFORE the pin defer so it runs AFTER it: a sweep must never
	// see neither the lease nor the pin. The apply lock already excludes a
	// sweep in another process; the ordering is defence in depth.
	dropLease, noteLeaseSnapshot := u.holdImageCleanupLease(&res, originalName, insp.Image, logger)
	defer dropLease()
	// A rollback keeps its snapshot; pin the image it needs.
	defer func() { u.pinKeptSnapshotImage(&res, originalName, insp, logger) }()

	// hctx carries the per-update facts every hook receives.
	hctx := hooks.Context{
		Container:   originalName,
		ContainerID: insp.ID,
		OldImage:    insp.ImageRef,
		NewImage:    targetImage,
	}

	// --- 1.4. Verify-before-pull (the verify-before-pull design) ---------------------------------
	// Verify the target's supply-chain attestations BEFORE any pull or side
	// effect. A block verdict aborts the update with NO pull; a configured
	// verifier also refuses an unpinned target (attestations bind to a digest,
	// not a mutable tag). nil verifier skips this entirely.
	if u.Verify != nil {
		if !isDigestPinned(targetImage) {
			res.VerifyBlocked = true
			res.Err = fmt.Errorf("verify-before-pull: target %q is not digest-pinned; refusing to pull an unverifiable image", targetImage)
			logger.Warn("updater: verify-before-pull refused unpinned target; NOT pulling",
				"container", originalName, "image", targetImage)
			return res
		}
		verdict := u.Verify.Evaluate(ctx, verify.Input{PinnedRef: targetImage, Labels: opts.Labels})
		res.VerifyDecision = verdict.Decision
		if verdict.Blocked() {
			res.VerifyBlocked = true
			res.Err = fmt.Errorf("verify-before-pull: blocked — %s", verdict.Summary())
			logger.Warn("updater: verify-before-pull BLOCKED; NOT pulling",
				"container", originalName, "image", targetImage, "reason", verdict.Summary())
			return res
		}
		if verdict.Decision == verify.DecisionBreakGlass {
			res.VerifyBreakGlass = true
			reason := ""
			if verdict.BreakGlass != nil {
				reason = verdict.BreakGlass.Reason
			}
			// Audit the override at the pull boundary; the deploy-time gate
			// records the store audit event, this closes the loop at pull.
			logger.Warn("updater: verify-before-pull OVERRIDDEN by break-glass; pulling",
				"container", originalName, "image", targetImage,
				"reason", reason, "detail", verdict.Summary())
		} else {
			logger.Info("updater: verify-before-pull passed",
				"container", originalName, "image", targetImage, "decision", string(verdict.Decision))
		}
	}

	// --- 1.44. Build the create config before touching the container ------
	// The new container's config is the old one minus the old image's
	// defaults, so it needs only the old image's config. Building it here,
	// before the pre-update hook, the pull and the stop, means a missing
	// image or a config we cannot rebuild faithfully aborts with nothing
	// changed and the old container still running.
	createCfg, err := u.buildCreateConfig(ctx, insp, targetImage)
	if err == nil {
		createCfg, err = docker.WithoutLabels(createCfg, opts.DropLabels)
	}
	if err != nil {
		res.Err = fmt.Errorf("build create config: %w", err)
		return res
	}

	// --- 1.441. Shared-network dependents (network_mode: container:X) ----
	// Found and prepared before the parent is touched: they must be
	// recreated onto the new parent, and an unverifiable set blocks the update.
	deps, err := u.findDependents(ctx, insp)
	if err != nil {
		if isCtxErr(err) {
			res.Err = err
			return res
		}
		res.DependentsBlocked = true
		res.Err = err
		logger.Warn("updater: shared-network dependents unverifiable; NOT updating",
			"container", originalName, "err", err)
		return res
	}

	// --- 1.45. An auto-inferred snapshot target (ApplyOptions.
	// SnapshotInferred) is only trusted while no other running container
	// shares it; the caller resolved it with InferSnapshotTarget, and the
	// check runs again right before the snapshot. A missing target is
	// refused here, before any side effect.
	if opts.SnapshotInferred && opts.SnapshotTarget == "" {
		res.Err = errors.New("snapshot auto-infer: no inferred target supplied")
		return res
	}

	// --- 1.47. The preserved name must be free ----------------------------
	// A leftover <name>-bulwark-old (a failed removal, an interrupted
	// update awaiting recovery) would make the rename fail after the stop,
	// bouncing the service on every cycle. Refuse before touching it.
	if left, err := u.Docker.InspectContainer(ctx, originalName+PreservedSuffix); err == nil && left != nil {
		res.Err = fmt.Errorf("container %s from an earlier update still exists; %s is not updated until it is gone (see the startup recovery report, or remove it by hand)", originalName+PreservedSuffix, originalName)
		return res
	}

	// --- 1.5. Pre-update hook ----------------------------------------------
	// Runs BEFORE pull so users can drain connections / take application-
	// level snapshots before any system mutations happen. Failure aborts.
	if opts.PreUpdateHook != "" {
		hctx.Action = hooks.ActionPreUpdate
		if err := ctx.Err(); err != nil {
			// The caller gave up before the hook started: nothing ran.
			res.Err = fmt.Errorf("not started: %w", err)
			return res
		}
		res.PreUpdateHookRan = true
		out, err := hookRunner.Run(ctx, opts.PreUpdateHook, hctx, 0)
		if err != nil {
			res.Err = fmt.Errorf("pre-update hook: %w", err)
			logger.Warn("updater: pre-update hook failed; aborting update",
				"hook", opts.PreUpdateHook, "container", originalName,
				"output", trimHookOutput(out))
			return res
		}
		logger.Info("updater: pre-update hook ok", "hook", opts.PreUpdateHook, "container", originalName)
	}

	// --- 1. Pull -----------------------------------------------------------
	logger.Info("updater: pulling image", "image", targetImage)
	if err := u.Docker.PullImage(ctx, targetImage); err != nil {
		res.Err = fmt.Errorf("pull: %w", err)
		return res
	}

	// --- 2.5. Take a filesystem snapshot, if configured ---------------------
	// We do this AFTER inspect (so we know we'll proceed) but BEFORE
	// stopping the container, so the snapshot captures a quiescent-as-
	// possible state of the volume. (We can't quiesce running data without
	// stopping the container; this is a best-effort point-in-time copy.)
	// An auto-inferred target is checked again here: a container that
	// started during the pull may now share the dataset.
	if opts.SnapshotInferred {
		if err := u.recheckInferredTarget(ctx, insp, opts.SnapshotTarget); err != nil {
			res.Err = err
			logger.Warn("updater: snapshot auto-infer refused on re-check; update not applied",
				"container", originalName, "err", err)
			return res
		}
	}
	if u.Snapshots != nil && opts.SnapshotTarget != "" {
		label := opts.SnapshotLabel
		if label == "" {
			label = originalName
		}
		snapID, err := u.Snapshots.Snapshot(ctx, opts.SnapshotTarget, label)
		if err != nil {
			// Snapshot failure aborts BEFORE we've made any container-level
			// changes, so there's nothing to roll back. Surface clearly.
			res.Err = fmt.Errorf("snapshot: %w", err)
			return res
		}
		res.SnapshotID = snapID
		hctx.SnapshotID = snapID
		noteLeaseSnapshot(snapID)
		logger.Info("updater: filesystem snapshot taken", "id", snapID, "target", opts.SnapshotTarget)
	}

	// Right before the parent stops: a container that joined it during the
	// hook or pull would lose its network. Nothing is touched yet.
	if err := u.checkDependentSet(ctx, insp, deps); err != nil {
		dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), u.recoveryTimeout())
		u.tryDestroySnapshot(dctx, &res, logger)
		dcancel()
		res.Err = err
		res.DependentsBlocked = !isCtxErr(err)
		return res
	}

	// --- 2.9. Journal the update, then detach from the caller's context --
	// From the stop on, containers change. The journal lets startup recovery
	// finish or undo an update a crash interrupts; an update that cannot be
	// journaled is not started. The recreate runs on a context the caller
	// cannot cancel (a scan timeout, a shutdown): a cancelled stop, rename
	// or health wait would otherwise strand the service half way. Its own
	// deadline still bounds it.
	// A caller that has already given up gets no recreate: past this point
	// the update would no longer listen to it.
	if err := ctx.Err(); err != nil {
		res.Err = fmt.Errorf("not started: %w", err)
		u.tryDestroySnapshot(context.WithoutCancel(ctx), &res, logger)
		return res
	}
	origPolicy := insp.RestartPolicy()
	keepJournal := false // set when a leftover must stay on record for recovery
	entry := JournalEntry{
		Container:  originalName,
		OldID:      insp.ID,
		OldImage:   insp.ImageRef,
		OldImageID: insp.Image,
		NewImage:   targetImage,
		SnapshotID: res.SnapshotID,
		// SnapshotTarget and SnapshotInferred let recovery repeat the
		// shared-dataset check before it restores an inferred target.
		SnapshotTarget:   opts.SnapshotTarget,
		SnapshotInferred: opts.SnapshotInferred,
		RestartPolicy:    origPolicy,
		Phase:            PhaseStopping,
		Started:          u.now(),
		HealthTimeout:    opts.HealthTimeout,
	}
	for _, d := range deps {
		entry.Dependents = append(entry.Dependents, JournalDependent{Name: d.name, ID: d.oldID, WasRunning: d.wasRunning, HealthTimeout: d.healthTimeout})
	}
	if u.Journal != nil {
		if err := u.Journal.Put(entry); err != nil {
			res.Err = fmt.Errorf("journal: %w", err)
			logger.Warn("updater: cannot journal the update; not applying it", "container", originalName, "err", err)
			u.tryDestroySnapshot(ctx, &res, logger)
			return res
		}
		defer func() {
			if keepJournal {
				return
			}
			if err := u.Journal.Delete(insp.ID); err != nil {
				logger.Warn("updater: could not clear the journal entry; startup recovery will report it", "container", originalName, "err", err)
			}
		}()
	}
	graceOverride, _ := insp.HealthcheckStartPeriod()
	opts.HealthTimeout = u.coverFirstProbe(originalName, insp, opts.HealthTimeout, logger)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), u.recreateBudget(insp, deps, graceOverride, opts.HealthTimeout))
	defer cancel()
	advance := func(p Phase) error {
		entry.Phase = p
		return u.journalPut(entry, logger)
	}
	// An auto-inferred target is checked once more right before a rollback
	// restores it: a container started since the snapshot may now share the
	// dataset, and restoring would revert its data while it runs.
	var restoreGuard func(context.Context) error
	if opts.SnapshotInferred {
		restoreGuard = func(ctx context.Context) error {
			return u.recheckInferredTarget(ctx, insp, opts.SnapshotTarget)
		}
	}

	// Once the parent may go down, its dependents lose their network: unless
	// the update ends Applied they are restarted, and a failure to do so
	// downgrades the outcome.
	defer func() { u.settleDependents(&res, deps, logger) }()

	// --- 3. Stop the old container -----------------------------------------
	logger.Info("updater: stopping old container", "container", originalName, "id", insp.ID)
	if err := u.Docker.StopContainer(ctx, insp.ID, u.StopTimeoutSec); err != nil {
		// The stop may have got part way (a client timeout, a cancelled
		// context, a daemon error): the old container can be down. Restart
		// it and confirm it runs. The data was not touched by the new image,
		// so the snapshot is not needed; destroy it so it doesn't leak.
		u.recoverBeforeCreate(&res, insp, originalName, fmt.Errorf("stop old: %w", err), true, origPolicy, opts.HealthTimeout, logger)
		return res
	}

	// --- 3.5. Keep the daemon's hands off the stopped old container --------
	// Docker starts a container with restart policy "always" on a daemon
	// or host restart even after a manual stop. Until the update finishes,
	// that would run the old container beside the new one on the same data.
	// Every path that starts it again puts the policy back.
	if err := u.setRestartPolicy(ctx, insp.ID, origPolicy, docker.RestartPolicyNone); err != nil {
		u.recoverBeforeCreate(&res, insp, originalName, fmt.Errorf("clear restart policy %q of the stopped old container: %w", origPolicy.Name, err), false, origPolicy, opts.HealthTimeout, logger) // the clear may have applied with its response lost; putting it back is idempotent
		return res
	}

	// --- 4. Rename old to preserve it for rollback -------------------------
	preservedName := originalName + PreservedSuffix
	if err := u.Docker.RenameContainer(ctx, insp.ID, preservedName); err != nil {
		u.recoverBeforeCreate(&res, insp, originalName, fmt.Errorf("rename old: %w", err), false, origPolicy, opts.HealthTimeout, logger)
		return res
	}
	_ = advance(PhaseRecreating) // a stale "stopping" only makes recovery more careful

	// --- 5. Create the new container ---------------------------------------
	newID, err := u.Docker.CreateContainer(ctx, originalName, createCfg)
	if err != nil {
		// A create whose ack was lost may still have made the container,
		// and an unstarted one holding the name blocks the rename back:
		// look it up by name and let the rollback remove it (the dependents
		// path does the same). Not the preserved old container.
		strayID := ""
		sctx, scancel := context.WithTimeout(context.Background(), recoveryTimeout)
		if stray, serr := u.Docker.InspectContainer(sctx, originalName); serr != nil {
			logger.Warn("updater: create failed and the name could not be checked for a container the daemon may have created", "container", originalName, "err", serr)
		} else if stray != nil && stray.ID != insp.ID {
			if isOurLostCreate(stray, originalName, createCfg) {
				strayID = stray.ID
			} else {
				logger.Warn("updater: create failed and the container found under the name is not the one it was creating: left alone", "container", originalName, "found", stray.ID, "found_name", stray.Name)
			}
		}
		scancel()
		rbErr := u.rollbackPreserved(insp.ID, originalName, preservedName, strayID, false, res.SnapshotID, &res.SnapshotDestroyed, restoreGuard, hctx, opts.RollbackHook, hookRunner, origPolicy, opts.HealthTimeout, logger)
		finishRollback(&res, fmt.Errorf("create new: %w", err), rbErr)
		return res
	}
	res.NewContainerID = newID
	entry.NewID = newID
	// Not fatal: without the new ID, recovery treats the container holding
	// the name as one it did not create and leaves it for a human.
	_ = advance(PhaseRecreating)

	// --- 6. Start the new container ----------------------------------------
	// Fatal: recovery must know the new container may have written to the
	// data, or it would destroy the snapshot instead of restoring it.
	if err := advance(PhaseStarted); err != nil {
		rbErr := u.rollbackPreserved(insp.ID, originalName, preservedName, newID, false, res.SnapshotID, &res.SnapshotDestroyed, restoreGuard, hctx, opts.RollbackHook, hookRunner, origPolicy, opts.HealthTimeout, logger)
		finishRollback(&res, fmt.Errorf("journal: %w", err), rbErr)
		return res
	}
	if err := u.Docker.StartContainer(ctx, newID); err != nil {
		rbErr := u.rollbackWithStrays(insp, deps, originalName, preservedName, newID, true, res.SnapshotID, &res.SnapshotDestroyed, restoreGuard, hctx, opts.RollbackHook, hookRunner, origPolicy, opts.HealthTimeout, logger)
		finishRollback(&res, fmt.Errorf("start new: %w", err), rbErr)
		return res
	}

	// --- 7. Health verification --------------------------------------------
	// Honour the container's own Docker HEALTHCHECK start_period when one
	// is defined: services that take 60s to come up shouldn't be rolled
	// back because Bulwark's 5s daemon default fired too early. The
	// per-container value is read from the inspect we already did in
	// step 2, so there's no extra Docker round-trip.
	healthy, finalStatus, verifiedStart, healthErr := u.waitHealthy(ctx, newID, graceOverride, opts.HealthTimeout)
	res.HealthStatus = finalStatus
	if !healthy {
		cause := fmt.Errorf("health check failed: status=%s", finalStatus)
		if healthErr != nil {
			cause = fmt.Errorf("health: %w", healthErr)
		}
		rbErr := u.rollbackWithStrays(insp, deps, originalName, preservedName, newID, true, res.SnapshotID, &res.SnapshotDestroyed, restoreGuard, hctx, opts.RollbackHook, hookRunner, origPolicy, opts.HealthTimeout, logger)
		finishRollback(&res, cause, rbErr)
		return res
	}

	// --- 7.5. Re-attach shared-network dependents to the new container ----
	// Also re-lists right before the old parent is removed (race check).
	// Fatal journal write, like "started": a crash mid re-point must not be
	// read as a crash during the health wait and rolled back under
	// dependents already moved to the new container.
	if len(deps) > 0 {
		if err := advance(PhaseRepointing); err != nil {
			rbErr := u.rollbackWithStrays(insp, deps, originalName, preservedName, newID, true, res.SnapshotID, &res.SnapshotDestroyed, restoreGuard, hctx, opts.RollbackHook, hookRunner, origPolicy, opts.HealthTimeout, logger)
			finishRollback(&res, fmt.Errorf("journal: %w", err), rbErr)
			return res
		}
	}
	results, late, cause, undoErr := u.repointDependents(ctx, insp, deps, newID, logger)
	if cause != nil {
		deps = append(deps, late...) // restarted after the rollback if running
		rbErr := u.rollbackWithStrays(insp, deps, originalName, preservedName, newID, true, res.SnapshotID, &res.SnapshotDestroyed, restoreGuard, hctx, opts.RollbackHook, hookRunner, origPolicy, opts.HealthTimeout, logger)
		finishRollback(&res, cause, joinRollbackErrs(undoErr, rbErr))
		return res
	}
	res.Dependents = results
	res.Warnings = append(res.Warnings, dependentWarnings(results)...)

	// --- 8. Cleanup: remove the preserved old container + snapshot --------
	// The update passed health. From here the journal is handled explicitly
	// (not by the deferred delete), with one rule: the snapshot is destroyed
	// only once no "started" entry is left on disk, because recovery would
	// read such an entry as a crash during the health wait and roll back.
	keepJournal = true
	recorded := u.Journal == nil || advance(PhaseHealthy) == nil
	// The update is decided: record the image it supersedes BEFORE the old
	// container goes (the apply lock already excludes a concurrent sweep;
	// this order is defence in depth). Only when the healthy phase is
	// journaled: if that write failed, a crash before the entry is cleared
	// leaves a "started" entry that recovery may not treat as applied, so
	// the image is left unrecorded. Unrecorded is never removed (the safe
	// direction), at the cost of leaking it.
	if recorded {
		u.recordSupersededImage(ctx, &res, originalName, insp, newID, logger)
	}
	removeErr := u.Docker.RemoveContainer(ctx, insp.ID, true)
	if removeErr != nil {
		// We don't roll back here — the new container is healthy. Leaving
		// the old one around as orphan is recoverable; the user can
		// `docker rm` it manually. Surface as a non-fatal warning.
		logger.Warn("updater: failed to remove preserved old container", "id", insp.ID, "err", removeErr)
	}
	gone := u.Journal == nil
	if !gone && (removeErr == nil || !recorded) {
		// Done, or the entry still says "started": clear it. A leftover with
		// no entry is never started by recovery, only reported.
		if err := u.Journal.Delete(insp.ID); err != nil {
			logger.Warn("updater: could not clear the journal entry; startup recovery will report it", "container", originalName, "err", err)
		} else {
			gone = true
		}
	}
	if recorded && !gone && res.SnapshotID != "" {
		// A "healthy" entry stays (the old container is still there, or the
		// delete failed). Drop the snapshot from it before retention owns
		// it; if that write fails the entry keeps it, and recovery of the
		// healthy update destroys it then.
		entry.SnapshotID = ""
		if err := advance(PhaseHealthy); err != nil {
			recorded = false
			logger.Warn("updater: snapshot left to the journal entry that names it", "container", originalName, "snapshot", res.SnapshotID)
		}
	}
	if recorded || gone {
		// Kept for retention (U10k) or destroyed now; no journal entry
		// names it any more.
		u.retainSnapshot(ctx, &res, originalName, opts.SnapshotTarget, insp.Image, logger)
	} else if res.SnapshotID != "" && entry.SnapshotID != "" {
		logger.Warn("updater: journal still says the update is unfinished; keeping the snapshot a recovery would restore", "container", originalName, "snapshot", res.SnapshotID)
	}

	// --- 9. Post-update hook -----------------------------------------------
	// The new container is healthy, the old has been cleaned up. Failure
	// of this hook is logged but does NOT roll back — the update is done.
	if opts.PostUpdateHook != "" {
		hctx.Action = hooks.ActionPostUpdate
		hctx.NewDigest = "" // populated by callers when known
		hooks.Invoke(ctx, hookRunner, opts.PostUpdateHook, hctx, logger)
	}
	res.Outcome = OutcomeApplied
	u.markVerified(newID, verifiedStart)
	logger.Info("updater: update applied", "container", originalName, "new_id", newID, "old_id", insp.ID)
	return res
}

// buildCreateConfig inspects the image the container was created from and
// rebuilds the create body for targetImage. Fails closed: without the old
// image's config, user-set fields cannot be told from inherited defaults.
func (u *Updater) buildCreateConfig(ctx context.Context, insp *docker.ContainerInspect, targetImage string) (docker.CreateContainerConfig, error) {
	if insp.Image == "" {
		return docker.CreateContainerConfig{}, errors.New("container inspect has no image ID")
	}
	oldImage, err := u.Docker.InspectImage(ctx, insp.Image)
	if err != nil {
		return docker.CreateContainerConfig{}, fmt.Errorf("inspect old image %s: %w", insp.Image, err)
	}
	if oldImage == nil {
		return docker.CreateContainerConfig{}, fmt.Errorf("old image %s not found", insp.Image)
	}
	return docker.NewCreateConfigFromInspect(insp, oldImage, targetImage)
}

// isOurLostCreate reports whether stray is the container a create of cfg under
// name may have left behind when its ack was lost: Docker answers a lookup by
// name that matches no name with a container whose ID merely starts with it,
// so the name must match exactly (Docker returns it with a leading slash), the
// container must never have been started, and it must carry the image the
// create asked for. Anything else is somebody else's and is never removed.
func isOurLostCreate(stray *docker.ContainerInspect, name string, cfg docker.CreateContainerConfig) bool {
	if stray == nil || stray.Name != "/"+name || stray.Running || stray.Restarting {
		return false
	}
	want := configImage(cfg.Config)
	return want != "" && configImage(stray.Config) == want
}

// configImage returns the "Image" field of a container Config block.
func configImage(raw json.RawMessage) string {
	var c struct{ Image string }
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	return c.Image
}

// finishRollback records the truthful outcome of a rollback triggered by
// cause. Only a rollback with no errors is OutcomeRolledBack.
func finishRollback(res *Result, cause, rbErr error) {
	if rbErr == nil {
		res.Outcome = OutcomeRolledBack
		res.RolledBack = true
		res.Err = cause
		return
	}
	res.Outcome = OutcomeRollbackFailed
	res.RolledBack = false
	res.Err = fmt.Errorf("%w; %w: %w", cause, ErrRollbackFailed, rbErr)
}

// recoverBeforeCreate handles a failure to stop or rename the old container,
// before any new container exists. It runs on a fresh context (the caller's
// may be the very thing that was cancelled) and:
//
//  1. after a failed stop (stopFailed), waits for it to settle daemon-side, so a
//     daemon still inside the stop grace period cannot kill the container
//     after it has been reported restored;
//  2. restarts the old container and confirms it is running;
//  3. renames it back if the daemon applied a rename the client never saw
//     acknowledged;
//  4. only then destroys the snapshot, which nothing has written past, so a
//     slow destroy cannot delay the restart.
func (u *Updater) recoverBeforeCreate(res *Result, old *docker.ContainerInspect, name string, cause error, stopFailed bool, policy docker.RestartPolicy, healthTimeout time.Duration, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout()+u.stopSettleWindow(old))
	defer cancel()
	logger.Warn("updater: could not take old container out of service; restarting it",
		"container", name, "id", old.ID, "err", cause)

	var err error
	if stopFailed {
		err = u.waitStopSettled(ctx, old)
	}
	if err == nil {
		err = u.startAndConfirm(ctx, old.ID)
	}
	if err == nil {
		err = u.ensureName(ctx, old.ID, name)
	}
	// The policy goes back after the start: a failure to restore it must
	// not keep the service down, only be reported.
	if err == nil {
		if perr := u.restoreRestartPolicy(ctx, old.ID, policy); perr != nil {
			u.tryDestroySnapshot(ctx, res, logger)
			res.Outcome = OutcomeRollbackFailed
			res.Err = fmt.Errorf("%w; %w: old container %s is running but %w, so it will not come back after a daemon restart", cause, ErrRollbackFailed, name, perr)
			return
		}
		// Running is not recovered: the restarted old container must also
		// pass the health rule of a normal update (own deadline). The data
		// was never touched, so the snapshot is destroyed either way.
		err = u.confirmOldHealthy(name, old.ID, healthTimeout, logger)
	}
	u.tryDestroySnapshot(ctx, res, logger)
	if err != nil {
		res.Outcome = OutcomeRollbackFailed
		res.Err = fmt.Errorf("%w; %w: old container %s may be down: %w", cause, ErrRollbackFailed, name, err)
		logger.Error("updater: old container could not be restarted; service may be down",
			"container", name, "id", old.ID, "err", err)
		return
	}
	res.Outcome = OutcomeStopFailedRestored
	res.Err = cause
}

// waitStopSettled polls until the container is no longer running or the
// stop settle window passes. A stop can fail on the client (timeout,
// cancelled context) while the daemon carries on and kills the container
// at the end of its grace period; restarting before then gets a 304 on a
// container that is about to die. If the window passes with the container
// still running, the daemon is not stopping it and it is left as it is.
// An inspect error is not terminal (an overloaded daemon is the usual
// reason the stop failed): polling continues to the deadline and the
// restart is still attempted. Only a container that is gone stops it.
func (u *Updater) waitStopSettled(ctx context.Context, old *docker.ContainerInspect) error {
	interval := u.HealthInterval
	if interval <= 0 {
		interval = time.Second
	}
	deadline := time.Now().Add(u.stopSettleWindow(old))
	for {
		insp, err := u.Docker.InspectContainer(ctx, old.ID)
		if err == nil && insp == nil {
			return errors.New("wait for stop to settle: old container not found")
		}
		if (err == nil && !insp.Running) || !time.Now().Before(deadline) {
			return nil
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("wait for stop to settle: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// stopSettleWindow is the longest the daemon may still be stopping the
// container after the client gave up: the larger of the configured stop
// timeout, the container's own StopTimeout and the engine default (10s),
// plus a margin.
func (u *Updater) stopSettleWindow(old *docker.ContainerInspect) time.Duration {
	if u.stopSettle > 0 {
		return u.stopSettle
	}
	return u.stopGrace(old) + 15*time.Second
}

// stopGrace is the longest the engine may take to stop c: the larger of
// the configured stop timeout and the grace the container itself asks for
// (docker.StopGrace: its StopTimeout, else the engine default, with
// wait-forever bounded). c may be nil.
func (u *Updater) stopGrace(c *docker.ContainerInspect) time.Duration {
	var cfg json.RawMessage
	if c != nil {
		cfg = c.Config
	}
	grace := docker.StopGrace(cfg, 0)
	if configured := docker.StopGrace(nil, u.StopTimeoutSec); u.StopTimeoutSec > 0 && configured > grace {
		grace = configured
	}
	return grace
}

// ensureName renames the container back to name when the daemon applied a
// rename whose response the client never received.
func (u *Updater) ensureName(ctx context.Context, id, name string) error {
	insp, err := u.Docker.InspectContainer(ctx, id)
	if err != nil {
		return fmt.Errorf("check old name: %w", err)
	}
	if insp == nil || insp.NameWithoutSlash() == name {
		return nil
	}
	if err := u.Docker.RenameContainer(ctx, id, name); err != nil {
		return fmt.Errorf("old container is running as %s, rename back failed: %w", insp.NameWithoutSlash(), err)
	}
	return nil
}

// startAndConfirm starts a container and confirms through inspect that it
// is running. A start the daemon accepts (including 304 Not Modified for a
// container it is still stopping) is not proof the service is up.
func (u *Updater) startAndConfirm(ctx context.Context, id string) error {
	if err := u.Docker.StartContainer(ctx, id); err != nil {
		return fmt.Errorf("start old: %w", err)
	}
	insp, err := u.Docker.InspectContainer(ctx, id)
	if err != nil {
		return fmt.Errorf("start old: confirm running: %w", err)
	}
	if insp == nil || !insp.Running {
		return errors.New("start old: container is not running after start")
	}
	return nil
}

// confirmOldHealthy waits, on a fresh context, until a restarted old container
// passes the same health rule as a normal update: its HEALTHCHECK (the wait
// covers the first probe), or, with none, a stable Running for the stability
// window. A restart that "runs" at the first inspect but then crash-loops or
// turns unhealthy must not be reported as a clean rollback. The container is
// left as it is on failure: never stopped again.
func (u *Updater) confirmOldHealthy(name, id string, healthTimeout time.Duration, logger *slog.Logger) error {
	ictx, icancel := context.WithTimeout(context.Background(), recoveryTimeout)
	insp, err := u.Docker.InspectContainer(ictx, id)
	icancel()
	if err != nil {
		return fmt.Errorf("old container %s restarted but its health could not be checked: %w", name, err)
	}
	if insp == nil {
		return fmt.Errorf("old container %s restarted but is gone", name)
	}
	// The forward path's timeout, not a fresh read of the labels: an
	// image-baked bulwark.health.timeout must not stretch the rollback wait.
	override := u.coverFirstProbe(name, insp, healthTimeout, logger)
	grace, _ := insp.HealthcheckStartPeriod()
	ctx, cancel := context.WithTimeout(context.Background(), u.healthBudget(grace, override))
	defer cancel()
	healthy, status, herr := u.waitForHealthyWithTimeout(ctx, id, grace, override)
	if herr != nil {
		return fmt.Errorf("old container %s restarted but did not stay healthy: %w", name, herr)
	}
	if !healthy {
		return fmt.Errorf("old container %s restarted but is not healthy: status=%s", name, status)
	}
	return nil
}

// recoveryTimeout is the per-phase bound for recovery container steps: the
// fixed budget plus the configured stop timeout. The rollback's stop of the
// new container sizes its own context from the container's grace period.
func (u *Updater) recoveryTimeout() time.Duration {
	if u.StopTimeoutSec > 0 {
		return recoveryTimeout + time.Duration(u.StopTimeoutSec)*time.Second
	}
	return recoveryTimeout
}

// restoreTimeout is the deadline for a data restore: the backend's own
// declaration when it makes one, else DefaultRestoreTimeout.
func (u *Updater) restoreTimeout() time.Duration {
	if rt, ok := u.Snapshots.(RestoreTimeouter); ok {
		if d := rt.RestoreTimeout(); d > 0 {
			return d
		}
	}
	return DefaultRestoreTimeout
}

// trimHookOutput is a tiny helper for surfacing hook stdout/stderr in
// log lines without dumping kilobytes.
// isDigestPinned reports whether ref carries a canonical @sha256:<64hex> digest —
// verify-before-pull can only attest a digest-bound reference, not a mutable tag.
func isDigestPinned(ref string) bool {
	at := strings.LastIndex(ref, "@")
	return at >= 0 && registry.IsSHA256Digest(strings.ToLower(ref[at+1:]))
}

func trimHookOutput(b []byte) string {
	if len(b) > 256 {
		return strings.TrimSpace(string(b[:256])) + "..."
	}
	return strings.TrimSpace(string(b))
}

// tryDestroySnapshot is a best-effort cleanup of a successfully-applied
// or aborted snapshot. Failures are warnings, never fatal — the data has
// already been preserved by the rollback / has been superseded by a
// successful update.
func (u *Updater) tryDestroySnapshot(ctx context.Context, res *Result, logger *slog.Logger) {
	if u.Snapshots == nil || res.SnapshotID == "" {
		return
	}
	if err := u.Snapshots.Destroy(ctx, res.SnapshotID); err != nil {
		logger.Warn("updater: failed to destroy filesystem snapshot", "id", res.SnapshotID, "err", err)
		return
	}
	res.SnapshotDestroyed = true
}

// rollbackPreserved reverses a partially-completed update and returns nil
// only when every step succeeded. Steps, in order:
//
//  1. Stop and remove the new container (newID, if one exists). If it cannot be
//     removed, stop: it may still hold the name and the data, so restoring
//     under it or starting a second instance on the same data is worse
//     than leaving the service down for a human.
//  2. Restore the data snapshot (if taken), on a deadline of its own
//     (restoreTimeout), before the old container can see the data. Only
//     when newRan: a new container that was never started wrote nothing,
//     so the snapshot is destroyed instead. For an auto-inferred target,
//     restoreGuard first re-runs the shared-dataset check; a refusal skips
//     the restore and leaves the old container stopped, like a failed
//     restore. The check narrows the window in which a newly started
//     container can share the dataset; it cannot close it, since one may
//     still start between the check and Restore.
//  3. Rename the old container back to its original name.
//  4. Start the old container and confirm it runs, but ONLY if its data
//     was restored (or no snapshot was involved). An old container is never
//     started on data the new image may have migrated: it stays stopped,
//     under its original name, and the snapshot is kept for a manual
//     restore. If only the rename failed, it is started under its
//     preserved name so the service is up, and the error says so.
//  5. Fire the rollback hook, whatever happened, so on-call hears of it.
//
// policy is the old container's original restart policy: put back before
// it is started, and kept cleared ("no") when it is left stopped.
//
// Every phase runs on a fresh context, never the caller's: rollback must
// complete even when the update's own context was cancelled.
//
// The snapshot is destroyed only in the unused case (no new container ran,
// newRan false: none was created, or it was never started), which sets *snapshotDestroyed. After a clean restore it is
// KEPT, untracked: nothing destroys or retains it, so image cleanup pins the
// image it needs (see pinKeptSnapshotImage).
func (u *Updater) rollbackPreserved(oldID, originalName, preservedName, newID string, newRan bool, snapshotID string, snapshotDestroyed *bool, restoreGuard func(context.Context) error, hctx hooks.Context, rollbackHook string, hookRunner hooks.Runner, policy docker.RestartPolicy, healthTimeout time.Duration, logger *slog.Logger) error {
	logger.Warn("updater: rolling back", "container", originalName, "old_id", oldID, "new_id", newID, "snapshot", snapshotID)

	var rbErrs []error
	fail := func(format string, args ...any) {
		rbErrs = append(rbErrs, fmt.Errorf(format, args...))
	}

	// Phase 1: take the new container away. Its own context, sized to the
	// stop grace period, so a slow stop cannot eat the restore's budget.
	newGone := true
	destroyUnused := false
	if newID != "" {
		// The new container inherited the old one's stop_grace_period; a
		// stop cut short of it is a SIGKILL partway through a clean
		// shutdown (a database), so the context covers that grace.
		ctx, cancel := context.WithTimeout(context.Background(), recoveryTimeout)
		newInsp, err := u.Docker.InspectContainer(ctx, newID)
		cancel()
		grace := u.stopGrace(newInsp)
		if err != nil {
			grace = docker.MaxStopGrace // grace unknown: do not cut a clean shutdown short
		}
		ctx, cancel = context.WithTimeout(context.Background(), recoveryTimeout+grace)
		if err := u.Docker.StopContainer(ctx, newID, u.StopTimeoutSec); err != nil {
			// Not fatal on its own: a forced remove kills it anyway.
			logger.Warn("updater: rollback: stop new failed; forcing removal", "container", originalName, "new_id", newID, "err", err)
		}
		cancel()
		// The forced remove gets its own deadline: a stop that waited out a
		// grace period longer than the recovery budget must not leave the
		// remove with an expired context.
		ctx, cancel = context.WithTimeout(context.Background(), recoveryTimeout)
		if err := u.Docker.RemoveContainer(ctx, newID, true); err != nil {
			newGone = false
			fail("remove new: %w", err)
		}
		cancel()
	}

	switch {
	case !newGone:
		fail("old container left stopped under %s: the new container may still be running; snapshot %q not restored", preservedName, snapshotID)
		u.keepStopped(oldID, policy, fail, logger)
	default:
		dataOK := true
		healthBad := false       // the restarted old container did not become healthy
		var restoreRefused error // set when restoreGuard refused the restore
		// Phase 2: data restore, on its own deadline (H6). Skipped when no
		// new container ever ran: nothing has written past the
		// snapshot, and a needless restore that fails would turn a harmless
		// abort into an outage (ZFS rollback -r also destroys newer
		// snapshots). The snapshot is destroyed instead.
		// The destroy waits until after phase 3, so a slow destroy (restic
		// prune) does not keep the service down.
		if u.Snapshots != nil && snapshotID != "" && !newRan {
			destroyUnused = true
		} else if u.Snapshots != nil && snapshotID != "" {
			var guardErr error
			if restoreGuard != nil {
				gctx, gcancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
				guardErr = restoreGuard(gctx)
				gcancel()
			}
			ctx, cancel := context.WithTimeout(context.Background(), u.restoreTimeout())
			if guardErr != nil {
				dataOK = false
				restoreRefused = guardErr
			} else if err := u.Snapshots.Restore(ctx, snapshotID); err != nil {
				dataOK = false
				fail("restore snapshot: %w", err)
			} else {
				logger.Info("updater: filesystem snapshot restored", "container", originalName, "id", snapshotID)
			}
			cancel()
		}

		// Phase 3: rename back and (only on good data) start.
		ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
		runningAs := originalName
		if err := u.Docker.RenameContainer(ctx, oldID, originalName); err != nil {
			// The daemon may have applied a rename whose response was lost.
			if insp, ierr := u.Docker.InspectContainer(ctx, oldID); ierr != nil || insp == nil || insp.NameWithoutSlash() != originalName {
				runningAs = preservedName
				fail("rename old back: %w", err)
			}
		}
		if dataOK {
			if err := u.restoreRestartPolicy(ctx, oldID, policy); err != nil {
				fail("%w", err)
			}
			if err := u.startAndConfirm(ctx, oldID); err != nil {
				fail("%w", err)
			} else {
				if runningAs != originalName {
					fail("old container is running under %s, not %s", preservedName, originalName)
				}
				// Running at one inspect is not a recovered service: wait
				// for health like a normal update would. Left as it is on
				// failure; the snapshot is kept then.
				if herr := u.confirmOldHealthy(runningAs, oldID, healthTimeout, logger); herr != nil {
					fail("%w", herr)
					healthBad = true
				}
			}
		} else if errors.Is(restoreRefused, detect.ErrSharedTarget) {
			// Never "restore by hand" here, nor "stop the sharers first":
			// a restore reverts the whole dataset, sharers' writes included.
			fail("restore snapshot refused: %w; old container left stopped as %s with its data unrestored. Snapshot %q is kept. Do not restore it: a restore rolls back the whole dataset, including what other containers wrote since the snapshot. Copy the paths only %s uses out of the snapshot instead, then start %s", restoreRefused, runningAs, snapshotID, originalName, runningAs)
		} else if restoreRefused != nil {
			fail("restore snapshot refused: the shared-dataset re-check refused or could not run: %w; old container left stopped as %s with its data unrestored: confirm no other container has written to the dataset since the snapshot before restoring snapshot %q", restoreRefused, runningAs, snapshotID)
		} else {
			fail("old container left stopped as %s: its data could not be restored; restore snapshot %q by hand before starting it", runningAs, snapshotID)
		}
		cancel()
		if !dataOK {
			u.keepStopped(oldID, policy, fail, logger)
		}

		if destroyUnused && !healthBad {
			ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
			if err := u.Snapshots.Destroy(ctx, snapshotID); err != nil {
				logger.Warn("updater: failed to destroy unused filesystem snapshot", "container", originalName, "id", snapshotID, "err", err)
			} else if snapshotDestroyed != nil {
				*snapshotDestroyed = true
			}
			cancel()
			snapshotID = "" // gone: the rollback hook must not be handed it
		}
	}

	if len(rbErrs) > 0 {
		logger.Error("updater: ROLLBACK FAILED", "container", originalName, "old_id", oldID, "new_id", newID, "snapshot", snapshotID, "errors", rollbackErrors(rbErrs).Error())
	}

	// Phase 4: the rollback hook fires whether or not the rollback worked;
	// a failed rollback is exactly when on-call most needs the signal.
	// Failures here are logged and non-fatal.
	if rollbackHook != "" && hookRunner != nil {
		ctx, cancel := context.WithTimeout(context.Background(), recoveryTimeout)
		hctx.Action = hooks.ActionRollback
		hctx.SnapshotID = snapshotID
		hooks.Invoke(ctx, hookRunner, rollbackHook, hctx, logger)
		cancel()
	}

	if len(rbErrs) == 0 {
		return nil
	}
	return rollbackErrors(rbErrs)
}

// rollbackErrors joins rollback step errors on one line (they end up in
// audit details and notifications) while keeping each one reachable by
// errors.Is and errors.As.
type rollbackErrors []error

func (e rollbackErrors) Error() string {
	parts := make([]string, len(e))
	for i, err := range e {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e rollbackErrors) Unwrap() []error { return e }

// waitForHealthy polls the new container's health status until either it
// reports healthy, an unhealthy status is returned (terminal — no point
// waiting longer), the timeout elapses, or the context is cancelled.
//
// Containers without a HEALTHCHECK have no Health field. For those, we
// require that the container stay Running, with no restart, for the
// stability window (default 60s) and past the StartupGrace period. This
// is weaker than a real health check but matches what most homelab
// containers actually configure. For every container, a restart
// (RestartCount up, StartedAt changed, Restarting) is a terminal failure.
func (u *Updater) waitForHealthy(ctx context.Context, id string, graceOverride time.Duration) (bool, docker.HealthStatus, error) {
	return u.waitForHealthyWithTimeout(ctx, id, graceOverride, 0)
}

// checkHealthTimeoutOverride validates a per-apply timeout (the label) against
// the updater's effective polling settings; 0 (no override) is always fine.
func (u *Updater) checkHealthTimeoutOverride(timeout time.Duration) error {
	if timeout <= 0 {
		return nil
	}
	interval := u.HealthInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	threshold := u.HealthThreshold
	if threshold <= 0 {
		threshold = 1
	}
	grace := u.StartupGrace
	if grace <= 0 {
		grace = 5 * time.Second
	}
	if need := time.Duration(threshold) * interval; timeout <= need {
		return fmt.Errorf("bulwark.health.timeout %s is not longer than health.threshold (%d) * health.interval (%s) = %s; refusing to update (it would always roll back)", timeout, threshold, interval, need)
	}
	if timeout <= grace {
		return fmt.Errorf("bulwark.health.timeout %s is not longer than the startup grace %s; refusing to update (it would always roll back)", timeout, grace)
	}
	return nil
}

// defaultStabilityWindow is how long a no-HEALTHCHECK container must stay
// Running with no restart when Updater.StabilityWindow is unset.
const defaultStabilityWindow = 60 * time.Second

// defaultHealthTimeout is the health wait when Updater.HealthTimeout is
// unset: it must outlast the default stability window plus the startup grace.
const defaultHealthTimeout = 120 * time.Second

// effectiveStabilityWindow is the stability window an apply really uses:
// the configured window, shortened to timeout-2*interval when the timeout is
// too short to hold it (two polls of slack, because polls drift and the
// accepting poll must still land before the deadline). The window only applies to containers without a
// HEALTHCHECK and must never turn an existing timeout into a guaranteed
// rollback, so an over-long window is clamped (clamped=true) rather than
// refused. The result is never negative.
func effectiveStabilityWindow(window, timeout, interval time.Duration) (eff time.Duration, clamped bool) {
	maxWin := timeout - 2*interval
	if maxWin < 0 {
		maxWin = 0
	}
	if window > maxWin {
		return maxWin, true
	}
	return window, false
}

// minUsefulWindow is the shortest effective stability window that still
// catches a crash loop; below it detection is effectively off.
const minUsefulWindow = 10 * time.Second

// logWindowClamp reports a clamped stability window. It is called only for a
// container without a HEALTHCHECK. An effective window below minUsefulWindow
// (or zero) while a longer one is configured is an ERROR: crash-loop
// detection is effectively disabled.
func (u *Updater) logWindowClamp(eff time.Duration, clamped bool, timeout, interval time.Duration) {
	if !clamped {
		return
	}
	wl := u.Logger
	if wl == nil {
		wl = slog.Default()
	}
	configured := u.stabilityWindow()
	if eff < minUsefulWindow && configured > eff {
		wl.Error(fmt.Sprintf("updater: crash-loop detection for containers without a HEALTHCHECK is effectively disabled: raise health.timeout to more than %s", configured+2*interval),
			"configured_window", configured.String(), "effective_window", eff.String(), "timeout", timeout.String(), "interval", interval.String())
		return
	}
	wl.Warn("updater: health.stability_window is longer than the health timeout allows; using a shorter window for this update (raise health.timeout to restore it)",
		"configured_window", configured.String(), "effective_window", eff.String(), "timeout", timeout.String(), "interval", interval.String())
}

func (u *Updater) stabilityWindow() time.Duration {
	if u.StabilityWindow > 0 {
		return u.StabilityWindow
	}
	return defaultStabilityWindow
}

// restartWatch detects a container that restarted (restart-policy crash
// loop) or stopped during the health wait. The new container is fresh, so
// its RestartCount baseline is 0 (a restart between StartContainer and the
// first inspect must fail); the StartedAt baseline is the first observed.
type restartWatch struct {
	everUp     bool
	baseStart  time.Time
	runningSet bool
	runningAt  time.Time
}

// observe returns a non-empty reason when insp shows a restart or a stop.
func (w *restartWatch) observe(insp *docker.ContainerInspect, at time.Time) string {
	if w.baseStart.IsZero() && !insp.StartedAt.IsZero() {
		w.baseStart = insp.StartedAt
	}
	switch {
	case insp.RestartCount > 0:
		return fmt.Sprintf("container restarted during health wait (restart count %d -> %d)", 0, insp.RestartCount)
	case insp.Restarting:
		return "container is restarting (restart policy crash loop)"
	case !w.baseStart.IsZero() && !insp.StartedAt.IsZero() && !insp.StartedAt.Equal(w.baseStart):
		return "container restarted during health wait (start time changed)"
	case w.everUp && !insp.Running:
		return "container stopped running during health wait"
	}
	if insp.Running {
		w.everUp = true
		if !w.runningSet {
			w.runningSet, w.runningAt = true, at
		}
	}
	return ""
}

// waitForHealthyWithTimeout is waitForHealthy with an optional per-apply
// timeout (from the bulwark.health.timeout label) that wins over the
// daemon-wide u.HealthTimeout when positive.
func (u *Updater) waitForHealthyWithTimeout(ctx context.Context, id string, graceOverride, timeoutOverride time.Duration) (bool, docker.HealthStatus, error) {
	ok, st, _, err := u.waitHealthy(ctx, id, graceOverride, timeoutOverride)
	return ok, st, err
}

// waitHealthy is waitForHealthyWithTimeout that also returns, on success,
// the engine's StartedAt for the container at the passing poll.
func (u *Updater) waitHealthy(ctx context.Context, id string, graceOverride, timeoutOverride time.Duration) (bool, docker.HealthStatus, time.Time, error) {
	now := u.Now
	if now == nil {
		now = time.Now
	}
	timeout := u.baseHealthTimeout(timeoutOverride)
	interval := u.HealthInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	grace := u.StartupGrace
	if grace <= 0 {
		grace = 5 * time.Second
	}
	// Per-container HEALTHCHECK start_period takes precedence over the
	// daemon-wide default. We don't clamp downward — a user who set
	// start_period=120s in their compose file knows their service.
	if graceOverride > 0 {
		grace = graceOverride
		// The ceiling on patience is the overall HealthTimeout. If the
		// declared start_period is longer than the configured timeout,
		// stretch the timeout to at least cover the start_period plus
		// one polling interval — otherwise we'd guarantee a rollback for
		// any container with a long startup probe.
		if minTimeout := graceOverride + interval; timeout < minTimeout {
			timeout = minTimeout
		}
	}

	deadline := now().Add(timeout)
	graceUntil := now().Add(grace)
	var lastStatus docker.HealthStatus
	healthyRun := 0 // consecutive healthy polls (health.threshold)
	window, clamped := effectiveStabilityWindow(u.stabilityWindow(), timeout, interval)
	clampLogged := false // logged lazily, the first time a poll shows no HEALTHCHECK
	var watch restartWatch

	for {
		select {
		case <-ctx.Done():
			return false, lastStatus, time.Time{}, ctx.Err()
		default:
		}

		insp, err := u.Docker.InspectContainer(ctx, id)
		if err != nil {
			return false, lastStatus, time.Time{}, err
		}
		if insp == nil {
			return false, lastStatus, time.Time{}, errors.New("container disappeared during health wait")
		}
		lastStatus = insp.Health

		// A restart-policy crash loop is a failed update with or without a
		// HEALTHCHECK: fail now rather than wait out the timeout (or, for a
		// container without a HEALTHCHECK, accept a flickering Running).
		if reason := watch.observe(insp, now()); reason != "" {
			return false, insp.Health, time.Time{}, errors.New(reason)
		}

		if insp.Health != docker.HealthHealthy {
			healthyRun = 0
		}
		switch insp.Health {
		case docker.HealthHealthy:
			healthyRun++
			if healthyRun >= u.HealthThreshold {
				return true, insp.Health, insp.StartedAt, nil
			}
		case docker.HealthUnhealthy:
			return false, insp.Health, time.Time{}, nil
		case docker.HealthNone:
			if !clampLogged {
				clampLogged = true
				u.logWindowClamp(window, clamped, timeout, interval)
			}
			// No HEALTHCHECK — accept once Running has held, with no restart,
			// for the stability window (measured from the first Running
			// poll) and the startup grace has passed.
			if insp.Running && !now().Before(graceUntil) && !now().Before(watch.runningAt.Add(window)) {
				return true, insp.Health, insp.StartedAt, nil
			}
		}

		if now().After(deadline) {
			return false, lastStatus, time.Time{}, fmt.Errorf("health check timed out after %s", timeout)
		}

		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return false, lastStatus, time.Time{}, ctx.Err()
		case <-t.C:
		}
	}
}
