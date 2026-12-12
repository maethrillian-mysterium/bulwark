package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/ranklancer/bulwark/internal/api"
	"github.com/ranklancer/bulwark/internal/configstore"
	"github.com/ranklancer/bulwark/internal/docker"
	"github.com/ranklancer/bulwark/internal/notifier"
	"github.com/ranklancer/bulwark/internal/scanner"
	"github.com/ranklancer/bulwark/internal/store"
	"github.com/ranklancer/bulwark/internal/updater"
	"github.com/ranklancer/bulwark/internal/verify"
	"github.com/ranklancer/bulwark/pkg/types"
)

// applyOutcome records the result of a single auto-apply attempt. It's
// keyed by container name in applyEligibleUpdates' returned map.
type applyOutcome struct {
	Success      bool
	RolledBack   bool
	StackSkipped bool   // eligible, but a peer in the same compose project failed first
	StackPeer    string // when StackSkipped, the peer container whose failure triggered the skip
	Blocked      bool   // held by the deploy-time trust gate (verdict=block)
	BreakGlass   bool   // trust gate failed but an audited break-glass override applied
	HoldReason   string // when Blocked by something other than the trust gate (e.g. a snapshot hold): why, and how to unblock
	Err          error
	NewImage     string
	OldImage     string
}

// selfHoldReason is the hold text for bulwark's own container.
const selfHoldReason = "bulwark's own container is never updated by bulwark (it would stop itself mid-update); update it by hand, e.g. docker compose pull && docker compose up -d"

// snapshotOverrideLookup yields the per-container override for the
// given container name. nil-safe: a daemon running without a
// configstore returns a zero override and the apply pipeline falls
// back to label-driven precedence.
type snapshotOverrideLookup func(name string) configstore.ContainerOverride

// applyEligibleUpdates walks scan results and runs the updater for those
// that qualify for auto-apply.
//
// Eligibility rules (conservative — opt-in, never aggressive):
//   - The result must have a pending update.
//   - SAFE updates auto-apply automatically.
//   - REVIEW updates auto-apply when the user has recorded an explicit
//     "approve" decision.
//   - BREAKING updates *never* auto-apply, even when approved. The whole
//     point of the BREAKING tier is "manual intervention required".
//
// Returns a map keyed by container name. Containers without an outcome key
// were not considered eligible.
func applyEligibleUpdates(ctx context.Context, results []scanner.Result, u *updater.Updater, st *store.Store, bus *api.EventBus, logger *slog.Logger, gate *verify.Gate, metrics *api.Metrics, overrides snapshotOverrideLookup) map[string]applyOutcome {
	if u == nil {
		return nil
	}
	return runApplyPhase(ctx, results, u, applyRecorder{st: st, bus: bus, logger: logger}, gate, metrics, overrides)
}

// applyEligibleDryRun runs the same checks as applyEligibleUpdates (trust
// gate, snapshot target, compose-stack holds) but never invokes the
// updater: every update that would be attempted gets a synthetic Success
// outcome, so the notification path renders "would be applied" only for
// those, and a held one is reported as held. Audit entries carry a
// "dry-run" detail and nothing is published live.
func applyEligibleDryRun(ctx context.Context, results []scanner.Result, u *updater.Updater, st *store.Store, logger *slog.Logger, gate *verify.Gate, overrides snapshotOverrideLookup) map[string]applyOutcome {
	return runApplyPhase(ctx, results, u, applyRecorder{st: st, logger: logger, dryRun: true}, gate, nil, overrides)
}

// applyRecorder writes the audit trail and live events of one apply phase.
// In dry-run nothing is published live, verdict metrics are not counted,
// and every audit detail is marked "dry-run" so it cannot be mistaken for
// something that happened.
type applyRecorder struct {
	st     *store.Store
	bus    *api.EventBus
	logger *slog.Logger
	dryRun bool
}

func (rec applyRecorder) record(r scanner.Result, action, eventType, detail string) {
	if rec.dryRun {
		detail = "dry-run: " + detail
	}
	rec.st.Audit(store.AuditEvent{Action: action, Container: r.Container.Name, Image: r.Container.Image, Level: r.Assessment.Level, Digest: r.RegistryDigest, Detail: detail})
	if !rec.dryRun {
		rec.bus.Publish(api.Event{Type: eventType, Container: r.Container.Name, Image: r.Container.Image, Detail: detail})
	}
}

// applyCandidate is one eligible update after the pre-apply checks: either
// held (with the outcome to report) or ready to apply with opts.
type applyCandidate struct {
	r       scanner.Result
	project string
	opts    updater.ApplyOptions
	held    *applyOutcome
	// proceeding are records about an update that goes ahead (break-glass
	// used, warn-mode would-block). They are written only when the update
	// is actually attempted, so a stack-skipped update never reads as if
	// an override had been used on it.
	proceeding []applyRecord
}

// applyRecord is one deferred log line, audit entry and live event.
type applyRecord struct {
	logMsg, action, eventType, detail string
}

// runApplyPhase is the apply pipeline shared by the real run and dry-run.
//
// Phase 1 runs every check that can hold an update without touching a
// container (unusable labels, the trust gate, the snapshot target). Any
// hold in a compose project holds the whole project: its peers are
// recorded as StackSkipped instead of being applied around the held one,
// whatever their dependency order.
//
// Phase 2 applies the rest in dependency-first order within each compose
// project. A failure (or rollback) skips the peers that come after it;
// auto-rollback of already-applied peers is out of scope, operators
// inspect the audit log and decide.
func runApplyPhase(ctx context.Context, results []scanner.Result, u *updater.Updater, rec applyRecorder, gate *verify.Gate, metrics *api.Metrics, overrides snapshotOverrideLookup) map[string]applyOutcome {
	logger := rec.logger
	if logger == nil {
		logger = slog.Default()
	}
	rec.logger = logger
	// Apply in dependency-first order within each Compose project so
	// services come up after the things they depend on are already on
	// their new image. Containers without a Compose project pass through
	// in scan order — they have no ordering relationship to anything else.
	ordered := scanner.SortByDependencies(results, logger)
	out := make(map[string]applyOutcome)
	heldStacks := make(map[string]string)   // project → first held peer
	failedStacks := make(map[string]string) // project → first peer that failed in phase 2
	markHeld := func(project, name string) {
		if _, seen := heldStacks[project]; project != "" && !seen {
			heldStacks[project] = name
		}
	}

	var candidates []applyCandidate
	for _, r := range ordered {
		if r.Skipped || r.Err != nil || !r.HasUpdate() || r.Assessment == nil {
			continue
		}
		project := r.Container.ComposeProject()
		if !levelEligible(r, rec.st) {
			continue // waiting for review or BREAKING: not a hold
		}
		if r.MonitorOnly {
			continue // bulwark.monitor-only: scanned and notified, never applied, not a hold
		}
		if u != nil && u.SelfID != "" && r.Container.ID == u.SelfID {
			// bulwark never updates its own container: stopping itself would
			// cut the update off half way (U04 M1). Held, without any label,
			// so the operator still hears a new version exists. Unlike other
			// holds it does not hold its compose project: the peers (a
			// socket proxy, say) must keep updating.
			logger.Info("apply: held, bulwark's own container", "container", r.Container.Name, "image", r.Container.Image, "dry_run", rec.dryRun)
			rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, selfHoldReason)
			candidates = append(candidates, applyCandidate{r: r, project: project, held: &applyOutcome{Blocked: true, HoldReason: selfHoldReason, OldImage: r.Container.Image, NewImage: pinnedRef(r)}})
			continue
		}
		if len(r.LabelProblems) > 0 {
			// An update that would otherwise auto-apply but carries
			// unusable bulwark.* labels is held, and like any hold it
			// holds its compose project.
			detail := "unusable bulwark.* labels: " + strings.Join(r.LabelProblems, "; ")
			logger.Warn("apply: held, unusable labels", "container", r.Container.Name, "reason", detail, "dry_run", rec.dryRun)
			rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, detail)
			markHeld(project, r.Container.Name)
			candidates = append(candidates, applyCandidate{r: r, project: project, held: &applyOutcome{Blocked: true, HoldReason: detail, OldImage: r.Container.Image, NewImage: pinnedRef(r)}})
			continue
		}
		c := prepareApply(ctx, r, u, rec, gate, metrics, overrides)
		c.project = project
		if c.held != nil {
			markHeld(project, r.Container.Name)
		}
		candidates = append(candidates, c)
	}

	for _, c := range candidates {
		r := c.r
		if c.held != nil {
			out[r.Container.Name] = *c.held
			continue
		}
		// bulwark.depends-on: never apply on top of a dependency that did not
		// apply cleanly this cycle (failed, rolled back, held or skipped).
		depSkipped := false
		for _, dep := range r.Dependencies {
			if doc, ok := out[dep]; ok && !doc.Success {
				out[r.Container.Name] = applyOutcome{StackSkipped: true, StackPeer: dep, OldImage: r.Container.Image, NewImage: r.Reference.String()}
				detail := fmt.Sprintf("bulwark.depends-on: dependency %q did not apply cleanly earlier in this cycle", dep)
				logger.Warn("apply: stack-skipped", "container", r.Container.Name, "peer", dep, "reason", detail, "dry_run", rec.dryRun)
				rec.record(r, store.ActionStackSkipped, api.EventApplyStackSkipped, detail)
				depSkipped = true
				break
			}
		}
		if depSkipped {
			continue
		}
		if c.project != "" {
			peer, skip := heldStacks[c.project]
			why := "was held"
			if !skip {
				peer, skip = failedStacks[c.project]
				why = "failed earlier in this cycle"
			}
			if skip {
				out[r.Container.Name] = applyOutcome{StackSkipped: true, StackPeer: peer, OldImage: r.Container.Image, NewImage: r.Reference.String()}
				logger.Warn("apply: stack-skipped", "container", r.Container.Name, "project", c.project, "peer", peer, "reason", why, "dry_run", rec.dryRun)
				rec.record(r, store.ActionStackSkipped, api.EventApplyStackSkipped, fmt.Sprintf("compose project %q: peer %q %s", c.project, peer, why))
				continue
			}
		}
		for _, p := range c.proceeding {
			logger.Warn(p.logMsg, "container", r.Container.Name, "image", r.Container.Image, "detail", p.detail, "dry_run", rec.dryRun)
			rec.record(r, p.action, p.eventType, p.detail)
		}
		if rec.dryRun {
			out[r.Container.Name] = applyOutcome{Success: true, NewImage: r.Reference.String(), OldImage: r.Container.Image}
			logger.Info("apply (dry-run): would apply", "container", r.Container.Name, "image", r.Container.Image, "level", r.Assessment.Level.String(), "snapshot_target", c.opts.SnapshotTarget,
				"pre_update_hook", c.opts.PreUpdateHook, "post_update_hook", c.opts.PostUpdateHook, "rollback_hook", c.opts.RollbackHook)
			rec.st.Audit(store.AuditEvent{Action: store.ActionApplied, Container: r.Container.Name, Image: r.Container.Image, Level: r.Assessment.Level, Digest: r.RegistryDigest, Detail: "dry-run"})
			continue
		}
		oc := applyOne(ctx, r, u, rec, c.opts)
		out[r.Container.Name] = oc
		if !oc.Success && c.project != "" {
			// Record this stack as failed so subsequent peers in the
			// same compose project will be skipped — even rolled-back
			// outcomes count, since a rollback means the new image was
			// rejected and applying its dependents would mismatch their
			// expectations.
			if _, seen := failedStacks[c.project]; !seen {
				failedStacks[c.project] = r.Container.Name
			}
		}
	}
	return out
}

// prepareApply runs the checks that can hold one eligible update before
// any container is touched: the deploy-time trust gate and the snapshot
// target. It returns the apply options, or a held outcome.
func prepareApply(ctx context.Context, r scanner.Result, u *updater.Updater, rec applyRecorder, gate *verify.Gate, metrics *api.Metrics, overrides snapshotOverrideLookup) applyCandidate {
	logger := rec.logger
	c := applyCandidate{r: r}
	hold := func(oc applyOutcome) applyCandidate {
		oc.OldImage = r.Container.Image
		oc.NewImage = pinnedRef(r)
		c.held = &oc
		return c
	}
	// --- deploy-time trust gate (P0): the trust engine that lets safe
	// automation flow. A passing verdict lets this already-eligible update
	// apply with confidence; only a failing block-mode verdict holds it.
	// A nil or disabled gate is a no-op (zero behavior change).
	if gate != nil && gate.Policy.Enabled {
		verdict := gate.Evaluate(ctx, verify.Input{PinnedRef: pinnedRef(r), Labels: r.Container.Labels})
		// The metric counts verdicts evaluated, including for an update
		// that is later stack-skipped; dry-run counts none.
		if !rec.dryRun {
			metrics.IncVerdict(string(verdict.Decision))
		}
		switch verdict.Decision {
		case verify.DecisionBlock:
			detail := verdict.Summary()
			logger.Warn("apply: blocked by trust gate", "container", r.Container.Name, "image", r.Container.Image, "reason", detail, "dry_run", rec.dryRun)
			rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, detail)
			return hold(applyOutcome{Blocked: true})
		case verify.DecisionBreakGlass:
			reason := ""
			if verdict.BreakGlass != nil {
				reason = verdict.BreakGlass.Reason
			}
			detail := "break-glass: " + reason + " - " + verdict.Summary()
			c.proceeding = append(c.proceeding, applyRecord{"apply: trust gate overridden by break-glass", store.ActionApplyBreakGlass, api.EventApplyBreakGlass, detail})
		case verify.DecisionWarn:
			// the design notes warn/observe: surface what WOULD block, then let the
			// apply proceed (warn never holds). Previously this verdict was
			// silent apart from the metric counter; now record a structured
			// log, an audit entry and a bus event so operators can see the
			// would-block set and progress warn -> identities -> block.
			warnDetail := "would-block (warn mode) [" + string(verdict.Remediation()) + "]: " + verdict.Summary()
			c.proceeding = append(c.proceeding, applyRecord{"apply: trust-gate would-block (warn mode)", store.ActionApplyWouldBlock, api.EventApplyWouldBlock, warnDetail})
		}
	}
	opts := updater.ApplyOptions{}
	// Snapshot precedence: a UI-set override (configstore) wins over
	// container labels. Within each tier, explicit dataset wins over
	// "auto-infer" so an operator can pin a specific dataset even
	// when the host mount table is misleading.
	var override configstore.ContainerOverride
	if overrides != nil {
		override = overrides(r.Container.Name)
	}
	plan := configstore.ComputeEffectiveSnapshot(r.Container.Labels, override)
	if plan.Dataset != "" {
		// Last check before the target reaches zfs/btrfs/restic as an
		// argument: the label parser and the configstore both validate,
		// but a value stored before that validation existed must not
		// slip through (argument injection, e.g. a leading "-").
		if err := types.ValidateSnapshotTarget(plan.Dataset); err != nil {
			detail := "snapshot target refused (" + plan.Reason + "): " + err.Error()
			logger.Error("apply: held, snapshot target refused", "container", r.Container.Name, "reason", detail, "dry_run", rec.dryRun)
			rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, detail)
			return hold(applyOutcome{Blocked: true, HoldReason: detail})
		}
	}
	// A container that asks for a snapshot is never applied without one:
	// resolve the target (explicit or inferred) or hold for review.
	target, holdReason := resolveSnapshotTarget(ctx, plan, u, r.Container.ID)
	if holdReason != "" {
		detail := "snapshot hold: " + holdReason
		logger.Warn("apply: held, snapshot wanted but no target", "container", r.Container.Name, "image", r.Container.Image, "reason", holdReason, "dry_run", rec.dryRun)
		rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, detail)
		return hold(applyOutcome{Blocked: true, HoldReason: detail})
	}
	if target != "" {
		opts.SnapshotTarget = target
		opts.SnapshotLabel = r.Container.Name
		opts.SnapshotInferred = plan.Dataset == ""
	}
	opts.PreUpdateHook, opts.PostUpdateHook, opts.RollbackHook = resolveHooks(r)
	// Per-container health wait (bulwark.health.timeout); 0 = daemon default.
	opts.HealthTimeout = docker.ParseLabels(r.Container.Labels).HealthTimeout
	// Forward labels so verify-before-pull honors a break-glass override
	// (operator-set labels only: the scanner drops image-baked bulwark.*
	// labels, see docker.OperatorLabels).
	opts.Labels = r.Container.Labels
	// Never carry an image-baked bulwark.* label onto the next image.
	opts.DropLabels = r.ImageBakedLabels
	c.opts = opts
	return c
}

// applyOne runs the updater for one prepared update and records the
// outcome.
func applyOne(ctx context.Context, r scanner.Result, u *updater.Updater, rec applyRecorder, opts updater.ApplyOptions) applyOutcome {
	logger := rec.logger
	logger.Info("apply: starting", "container", r.Container.Name, "image", r.Container.Image, "level", r.Assessment.Level.String(), "snapshot_target", opts.SnapshotTarget, "project", r.Container.ComposeProject())
	// Pass the SAME digest-pinned target the trust gate above just verified
	// (pinnedRef(r), the identical helper used at the gate call ~30 lines up)
	// rather than the unpinned r.Reference.String(). The real scanner never
	// digest-pins Reference -- it stores the registry digest separately in
	// RegistryDigest -- so passing Reference.String() here meant the updater's
	// own verify-before-pull digest check (internal/updater/updater.go) would
	// refuse EVERY real update once verify was enabled: it verified
	// pinnedRef(r) but was asked to pull an unpinned tag. pinnedRef falls back
	// to the unpinned ref when RegistryDigest is empty, so this stays
	// fail-closed -- it never fabricates a digest pin that isn't there.
	res := u.ApplyWithOptions(ctx, r.Container.ID, pinnedRef(r), opts)
	oc := applyOutcome{
		NewImage:   res.NewImage,
		OldImage:   res.OldImage,
		Success:    res.Err == nil && !res.RolledBack,
		RolledBack: res.RolledBack,
		Err:        res.Err,
	}
	ev := store.AuditEvent{
		Container: r.Container.Name,
		Image:     r.Container.Image,
		Level:     r.Assessment.Level,
		Digest:    r.RegistryDigest,
	}
	var liveType string
	switch {
	case oc.Success:
		ev.Action = store.ActionApplied
		ev.Detail = fmt.Sprintf("%s → %s", res.OldImage, res.NewImage)
		liveType = api.EventApplySuccess
		logger.Info("apply: success", "container", r.Container.Name, "new_id", res.NewContainerID)
	case oc.RolledBack:
		ev.Action = store.ActionRolledBack
		if res.Err != nil {
			ev.Detail = res.Err.Error()
		}
		liveType = api.EventApplyRolledBack
		logger.Warn("apply: rolled back", "container", r.Container.Name, "err", res.Err)
	default:
		ev.Action = store.ActionAppliedFailed
		if res.Err != nil {
			ev.Detail = res.Err.Error()
		}
		liveType = api.EventApplyFailed
		logger.Error("apply: failed", "container", r.Container.Name, "err", res.Err)
	}
	rec.st.Audit(ev)
	rec.bus.Publish(api.Event{
		Type:      liveType,
		Container: r.Container.Name,
		Image:     r.Container.Image,
		Detail:    ev.Detail,
	})
	return oc
}

// eligibleForApply implements the SAFE-or-approved-REVIEW rule. A nil store
// disables the approval lookup, which means only SAFE updates qualify.
// Unusable bulwark.* labels are checked by runApplyPhase after this, so a
// label problem is reported as a hold only on an update that would
// otherwise auto-apply.
func levelEligible(r scanner.Result, st *store.Store) bool {
	switch r.Assessment.Level {
	case types.RiskSafe:
		return true
	case types.RiskReview:
		if st == nil {
			return false
		}
		// Primary key uses Container.ID (stable across Compose recreates).
		// Legacy fallback honours pre-Phase-10 records keyed on
		// Container.Name so an existing approval doesn't silently become
		// "no decision recorded" the moment a user upgrades Bulwark.
		primary := store.ApprovalKey{ContainerID: r.Container.ID, RegistryDigest: r.RegistryDigest}
		legacy := store.ApprovalKey{ContainerID: r.Container.Name, RegistryDigest: r.RegistryDigest}
		if r.Container.ID == "" {
			primary = legacy
		}
		dec, err := st.LookupDecisionOrLegacy(primary, legacy)
		if err != nil || dec == nil {
			return false
		}
		return dec.Decision == store.DecisionApproved
	default:
		// BREAKING (and anything unknown) never auto-applies.
		return false
	}
}

// adjustEventActions overrides the Action field on events for which an
// auto-apply attempt was made, so notifications show "Auto-updated" or
// "ROLLBACK" instead of the default "Review needed". Failure-class outcomes
// (blocked by the trust gate, rolled back, failed without rolling back) also
// get their reason prepended to the event Rationale so every channel's body
// says why; the error text is scrubbed and truncated by notifier.FailureReason.
//
// A rollback that itself failed cannot be told apart yet: updater.Result has
// no field for it (rollbackPreserved's return value is discarded), so it is
// reported as an ordinary rollback.
func adjustEventActions(events []notifier.Event, applyMap map[string]applyOutcome) {
	for i, e := range events {
		oc, ok := applyMap[e.Container]
		if !ok {
			continue
		}
		switch {
		case oc.Blocked:
			events[i].Action = types.ActionBlocked
			held := "Held by the deploy-time trust gate; the update was NOT applied."
			if oc.HoldReason != "" {
				held = "Held: " + oc.HoldReason + ". The update was NOT applied."
			}
			events[i].Rationale = withFailureReason(held, e.Rationale)
		case oc.StackSkipped:
			events[i].Action = types.ActionStackSkipped
		case oc.RolledBack:
			events[i].Action = types.ActionRolledBack
			events[i].Rationale = withFailureReason(failureLine("Update failed and was rolled back", oc.Err), e.Rationale)
		case oc.Success:
			events[i].Action = types.ActionAutoUpdated
		case oc.Err != nil:
			// Apply failed with no rollback. The failing stage is unknown
			// (inspect, verify, hook, pull and snapshot errors all precede
			// any change to the service), so do not claim the service is
			// up or down; tell the operator to check.
			events[i].Action = types.ActionFailed
			events[i].Rationale = withFailureReason(didNotCompleteLine(oc.Err), e.Rationale)
		}
	}
}

// resolveHooks returns the pre-update, post-update and rollback hook paths
// for one scan result: the container's own bulwark.hook.* label, else the
// merged overrides.containers entry, else none. A label and an override that
// set the same hook to different paths never reach here: the scanner holds
// that container (hookSourceConflicts), so neither silently wins.
//
// Both sources are operator-only: the scanner drops bulwark.* labels baked
// into the image (docker.OperatorLabels), the config file is the operator's,
// and the hook runner refuses any path outside hooks_root at run time.
func resolveHooks(r scanner.Result) (pre, post, rollback string) {
	pick := func(label, fromConfig string) string {
		if v := r.Container.Labels[label]; v != "" {
			return v
		}
		return fromConfig
	}
	return pick("bulwark.hook.pre-update", r.Override.PreUpdateHook),
		pick("bulwark.hook.post-update", r.Override.PostUpdateHook),
		pick("bulwark.hook.rollback", r.Override.RollbackHook)
}

func didNotCompleteLine(err error) string {
	if reason := notifier.FailureReason(err); reason != "" {
		return "Update did not complete: " + reason + ". Check the container's state."
	}
	return "Update did not complete. Check the container's state."
}

func failureLine(prefix string, err error) string {
	if reason := notifier.FailureReason(err); reason != "" {
		return prefix + ": " + reason
	}
	return prefix + "."
}

func withFailureReason(reason, rationale string) string {
	if rationale == "" {
		return reason
	}
	return reason + "\n" + rationale
}

// pinnedRef returns the ref that must be verified and applied for this scan
// result. It is idempotent: whenever a freshly resolved RegistryDigest is
// available, it ALWAYS reconstructs the pin from the repository + tag +
// RegistryDigest, discarding any digest that may already be present on
// r.Reference. It never trusts a pre-existing "@..." on Reference itself.
//
// Why this matters (self-pinning feedback loop): applying an update
// rewrites the running container's Config.Image to a digest-pinned value
// (internal/updater/updater.go's NewCreateConfigFromInspect via
// internal/docker/write.go). On the NEXT scan, registry.Parse splits that
// image back into a Reference whose Digest is now the (increasingly
// stale) PREVIOUSLY-applied digest, while Tag is still populated -- so
// the container remains apply-eligible. A pinnedRef that bailed out just
// because the incoming ref already contained "@" would keep re-verifying
// and re-pulling that STALE digest forever: PullImage pulls the digest
// that's already running, the container is recreated identical, and the
// pipeline reports ActionApplied/AutoUpdated even though nothing changed.
// Containers would silently stop receiving security updates while the
// audit trail and notifications kept claiming they were patched.
//
// So the digest on r.Reference is never trusted here -- only
// r.RegistryDigest, which the scanner resolves fresh on every scan, is.
// Only when RegistryDigest is empty do we fall back to the unpinned
// r.Reference.String(); the updater refuses non-digest-pinned targets
// when verify is enabled, so this stays fail-closed.
func pinnedRef(r scanner.Result) string {
	if r.RegistryDigest == "" {
		return r.Reference.String()
	}
	ref := r.Reference.FullName()
	if r.Reference.Tag != "" {
		ref += ":" + r.Reference.Tag
	}
	return ref + "@" + r.RegistryDigest
}
