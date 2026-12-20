package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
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
	// NotStarted: the cycle was cancelled (shutdown drain, trigger timeout)
	// before this update touched any container, so it was never attempted
	// or stopped before its stop. Not a failure: no alarm, no failure memory,
	// no stack-skip of its peers, no notification this cycle (the next cycle
	// picks the update up and reports it then).
	NotStarted bool
	// Interrupted: the cycle was cancelled after the pre-update hook ran
	// but before any container was touched. Reported (the hook's side
	// effects stay), but no verdict on the image: no failure memory, no
	// hold, and its notification is not marked sent, so the notice of the
	// cycle that does apply the update is not silenced.
	Interrupted bool
	// Outcome is the updater's classified outcome (empty when no apply was
	// attempted). The dead-man ping reads rollback_failed and
	// stop_failed_restored from it.
	Outcome  updater.Outcome
	NewImage string
	OldImage string

	// NewContainerID and Dependents report what an applied update created:
	// the container's new ID and the shared-network dependents that were
	// recreated onto it (they have new IDs too).
	NewContainerID string
	Dependents     []updater.DependentResult
}

// dependentsHoldReason is the hold reason for an update refused by the
// shared-network pre-flight. Bulwark's own container is a distinct case: it
// is not about dependents at all.
func dependentsHoldReason(err error) string {
	if errors.Is(err, updater.ErrOwnNetnsParent) {
		return "bulwark's own container (or one sharing its network namespace): update it by hand"
	}
	return "shared-network dependents: " + notifier.FailureReason(err)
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
	// pinned: a human-approved digest; the updater's verify-before-pull
	// uses the pinned policy too (see withPinnedVerifier).
	pinned bool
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
	// Containers sharing another's network (network_mode: container:X) keep
	// this order: a dependent updated first is re-pointed by its parent's
	// update (which lists fresh); a parent first re-attaches the dependent,
	// whose own update then runs on its new ID (netIDs).
	ordered := scanner.SortByDependencies(results, logger)
	idmap := newNetIDs()
	out := make(map[string]applyOutcome)
	heldStacks := make(map[string]string)   // project → first held peer
	failedStacks := make(map[string]string) // project → first peer that failed in phase 2
	// heldNames are containers that hold their compose project AND the
	// containers that name them in bulwark.depends-on. Some have an outcome
	// of their own (gate holds); others do not (failed holds, errored-scan
	// holds, restarting containers skipped by the scanner, and hold-only
	// peers of a per-image trigger). heldDependents is the reverse
	// direction, used only for hold-only peers: a selected container that a
	// hold-only peer depends on is skipped too (fail closed).
	heldNames := make(map[string]bool)
	heldDependents := make(map[string]string) // dependency name -> hold-only peer depending on it
	markHeld := func(project, name string) {
		heldNames[name] = true
		if _, seen := heldStacks[project]; project != "" && !seen {
			heldStacks[project] = name
		}
	}
	holdPeer := func(r scanner.Result, project string) { markHeld(project, r.Container.Name) }
	// holds are the containers phase 1 evaluated and held this cycle, with
	// why; they are remembered (rememberHolds) so a later cycle where the
	// container's scan errors keeps holding (erroredScanHold).
	// evalStart bounds what this phase may clear: a hold another process
	// records after it is newer than this evaluation and survives. The
	// evaluation starts with the scan whose results it judges.
	evalStart := scanStartFrom(ctx)
	// judged are the containers this phase reached a definite verdict on
	// that is not a hold (no update, monitor-only, BREAKING, REVIEW awaiting
	// approval, rejected, cooldown, unsigned SAFE, applied). Only they clear
	// a stack-hold record: a container whose checks could not run (an
	// errored or incomplete scan, unreadable state, no scanner, a cancelled
	// apply, a skip) keeps what it had. memHeld are the containers held
	// only by memory this cycle (an errored or incomplete scan).
	judged := make(map[string]scanner.Result)
	memHeld := make(map[string]bool)
	var holds []store.StackHoldRecord
	remember := func(r scanner.Result, project, kind, reason string) {
		holds = append(holds, store.StackHoldRecord{
			ContainerID: r.Container.ID, ContainerName: r.Container.Name, ComposeProject: project,
			RegistryDigest: r.RegistryDigest, Kind: kind, Reason: reason,
		})
	}

	var candidates []applyCandidate
	hist := newScanHistory(rec.st)
	for _, r := range ordered {
		project := r.Container.ComposeProject()
		if r.SkippedRestarting() {
			// Skipped because it is crash-looping (docker.include_restarting
			// is false): its state is unknown, so like a held update it
			// holds its compose project and its depends-on dependents.
			logger.Info("apply: restarting container holds its stack", "container", r.Container.Name, "project", project, "dry_run", rec.dryRun)
			// Its update was not evaluated: its stack-hold record, if any,
			// is kept as it is (rememberHolds), neither written nor cleared.
			holdPeer(r, project)
			continue
		}
		if r.MonitorOnly {
			if !r.Skipped && !incompleteScan(r) {
				judged[r.Container.Name] = r // never a hold, whatever it carried
			}
			continue // bulwark.monitor-only: scanned and notified, never applied, not a hold
		}
		if r.HoldOnly && u != nil && u.SelfID != "" && r.Container.ID == u.SelfID {
			continue // bulwark itself: never applied, and its hold holds no peers
		}
		if r.HoldOnly {
			// A peer carried by a per-image trigger: it is never applied
			// and its trust gate, labels and snapshot target are not
			// evaluated (no audit entries, no gate network calls, no side
			// effects for a container the operator did not select). Whether
			// it would have held is unknown, so fail closed: it holds.
			logger.Info("apply: unselected peer with an apply-eligible update holds the selected container's stack", "container", r.Container.Name, "project", project, "dry_run", rec.dryRun)
			holdPeer(r, project)
			for _, dep := range r.Dependencies {
				if _, ok := heldDependents[dep]; !ok {
					heldDependents[dep] = r.Container.Name
				}
			}
			continue
		}
		if incompleteScan(r) {
			// The scan errored, or did not learn both digests, so there is
			// no candidate to judge. If the container still carries a failed
			// update nobody approved again, or was held when it was last
			// evaluated, it is a held dependency all the same: its compose
			// peers and depends-on dependents must not move on without it.
			if u != nil && u.SelfID != "" && r.Container.ID == u.SelfID {
				continue // bulwark itself: never applied, and it holds no peers
			}
			if why := erroredScanHold(r, rec.st, gate, hist); why != "" {
				logger.Info("apply: held for review", "container", r.Container.Name, "image", r.Container.Image, "reason", why, "dry_run", rec.dryRun)
				markHeld(project, r.Container.Name)
				memHeld[r.Container.Name] = true
			}
			continue
		}
		if r.Skipped || r.Err != nil {
			continue
		}
		if !r.HasUpdate() || r.Assessment == nil {
			if !r.HasUpdate() {
				judged[r.Container.Name] = r // both digests known, nothing to apply
			}
			continue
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
		// keepRemembered: a check on this good scan could not run, so it
		// is no verdict; a hold remembered from its last evaluation keeps
		// holding its stack this cycle, as on an errored scan.
		keepRemembered := func(check string) {
			if rec.st == nil {
				return
			}
			if why := rememberedHold(r, rec.st); why != "" {
				logger.Info("apply: held for review", "container", r.Container.Name, "image", r.Container.Image, "reason", check+" could not run, and "+why, "dry_run", rec.dryRun)
				markHeld(project, r.Container.Name)
				memHeld[r.Container.Name] = true
			}
		}
		tier, why := applyEligibility(r, rec.st, gate)
		if tier == tierHold {
			if !unknownEligibility(why) {
				judged[r.Container.Name] = r
			} else {
				keepRemembered("an eligibility check")
			}
			if why != "" {
				logger.Info("apply: held for review", "container", r.Container.Name, "image", r.Container.Image, "level", r.Assessment.Level.String(), "reason", why, "dry_run", rec.dryRun)
			}
			continue // waiting for review or BREAKING: not a hold
		}
		if tier == tierFailedHold {
			// A digest that failed or rolled back stays held until a human
			// approves it again. Like any hold it holds its compose project:
			// dependents must not move onto a new image while this one stays
			// on the old one.
			logger.Info("apply: held for review", "container", r.Container.Name, "image", r.Container.Image, "level", r.Assessment.Level.String(), "reason", why, "dry_run", rec.dryRun)
			holdPeer(r, project)
			remember(r, project, "failed", why)
			continue
		}
		// Image cooldown, applied before verify: a digest bulwark has not
		// known long enough waits, and the verify gate is not even evaluated.
		// Like REVIEW awaiting approval it is not a hold: it holds no compose
		// project and yields no outcome entry. A human approval of this exact
		// digest (tierPinned) bypasses the cooldown: the operator vouches for it.
		if r.Deferred() && tier != tierPinned {
			logger.Info("apply: deferred by cooldown", "container", r.Container.Name, "image", r.Container.Image,
				"reason", r.CooldownReason, "until", r.CooldownUntil.UTC().Format(time.RFC3339), "dry_run", rec.dryRun)
			if !r.CooldownUntil.IsZero() {
				judged[r.Container.Name] = r // a measured age; a cooldown that could not be checked is no verdict
			} else {
				keepRemembered("the cooldown check")
			}
			continue
		}
		// An unpinned SAFE update applies only when the gate VERIFIED a
		// trusted signature; an unverified one stays REVIEW, like an update
		// awaiting approval: not a hold, so it holds nothing (a break-glass
		// label does not stand in for a pin). This is settled before the
		// label check, so a label problem is a hold only on an update that
		// would otherwise auto-apply.
		// From here on, checks call out (trust gate, snapshot auto-infer)
		// on the cycle's context. A cancelled cycle (shutdown drain, trigger
		// timeout) makes them fail, which is no verdict: the update is left
		// not started, with no hold recorded and no alarm.
		if notStartedOnCancel(ctx, rec, r, project, &candidates) {
			continue
		}
		verdict := trustVerdict(ctx, r, gate, tier, rec, metrics)
		if notStartedOnCancel(ctx, rec, r, project, &candidates) {
			continue
		}
		if tier == tierSigned && !signatureVerified(verdict) {
			summary := "no trust gate"
			if verdict != nil {
				summary = verdict.Summary()
			}
			logger.Info("apply: held for review", "container", r.Container.Name, "image", r.Container.Image, "level", r.Assessment.Level.String(),
				"reason", "not pinned and no trusted signature verified: "+summary, "dry_run", rec.dryRun)
			if verdict != nil && verdict.Signature.Evaluated && verdict.Signature.Err == nil {
				judged[r.Container.Name] = r // definitely unsigned, not a check that errored
			} else {
				keepRemembered("the signature check")
			}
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
			remember(r, project, "labels", detail)
			candidates = append(candidates, applyCandidate{r: r, project: project, held: &applyOutcome{Blocked: true, HoldReason: detail, OldImage: r.Container.Image, NewImage: pinnedRef(r)}})
			continue
		}
		c := prepareApply(ctx, r, u, rec, verdict, overrides, tier)
		if notStartedOnCancel(ctx, rec, r, project, &candidates) {
			continue
		}
		c.project = project
		if c.held != nil {
			markHeld(project, r.Container.Name)
			kind, why := "hold", c.held.HoldReason
			if why == "" {
				kind, why = "trust-gate", "blocked by the deploy-time trust gate"
			}
			remember(r, project, kind, why)
		}
		candidates = append(candidates, c)
	}
	// An unheld incomplete scan holds no project, but had its scan
	// succeeded it would have been stack-skipped behind a held or failed
	// peer, and that skip would hold its own depends-on dependents: phase 2
	// treats it as not clean then (incompleteUnclean).
	incompleteByName := make(map[string]scanner.Result)
	for _, r := range ordered {
		if incompleteScan(r) && !r.MonitorOnly && !r.HoldOnly && !heldNames[r.Container.Name] {
			incompleteByName[r.Container.Name] = r
		}
	}

	if !rec.dryRun && len(holds) > 0 {
		// Record phase 1's holds now (no clears yet), so a crash during
		// phase 2 cannot lose them.
		rememberHolds(rec.st, holds, nil, time.Time{}, logger)
	}

	for _, c := range candidates {
		r := c.r
		if c.held != nil {
			out[r.Container.Name] = *c.held
			continue
		}
		if err := ctx.Err(); err != nil && !rec.dryRun {
			// The cycle was cancelled (shutdown drain, trigger timeout): no
			// further update starts. Leave the rest unattempted rather than
			// report each as a failed update (a false alarm that would also
			// stack-skip its peers and hold its digest in failure memory).
			// The next cycle picks them up.
			logger.Info("apply: not started, the cycle was cancelled", "container", r.Container.Name, "reason", err)
			out[r.Container.Name] = notStartedOutcome(r)
			continue
		}
		// bulwark.depends-on: never apply on top of a dependency that did not
		// apply cleanly this cycle (failed, rolled back, held or skipped).
		depSkipped := false
		depPeers := append([]string(nil), r.Dependencies...)
		if peer, ok := heldDependents[r.Container.Name]; ok {
			depPeers = append(depPeers, peer)
		}
		for _, dep := range depPeers {
			doc, ok := out[dep]
			// An incomplete scan behind a failure earlier in this cycle
			// would have been stack-skipped: not clean either.
			depFailed := !ok && incompleteUnclean(dep, incompleteByName, out, heldNames, heldStacks, failedStacks, map[string]bool{})
			if (ok && !doc.Success) || (!ok && (heldNames[dep] || depFailed)) {
				out[r.Container.Name] = applyOutcome{StackSkipped: true, StackPeer: dep, OldImage: r.Container.Image, NewImage: r.Reference.String()}
				detail := fmt.Sprintf("bulwark.depends-on: dependency %q did not apply cleanly earlier in this cycle", dep)
				if !ok && (heldNames[dep] || depFailed) {
					detail = fmt.Sprintf("bulwark.depends-on: %q is held or not selected and may not apply cleanly", dep)
				}
				logger.Warn("apply: stack-skipped", "container", r.Container.Name, "peer", dep, "reason", detail, "dry_run", rec.dryRun)
				rec.record(r, store.ActionStackSkipped, api.EventApplyStackSkipped, detail)
				depSkipped = true
				break
			}
		}
		if depSkipped {
			continue
		}
		if peer, ok := netParentSkip(r, results, out); ok {
			// The container shares this peer's network, which did not update
			// cleanly: leave it as it is, project or not.
			out[r.Container.Name] = applyOutcome{StackSkipped: true, StackPeer: peer, OldImage: r.Container.Image, NewImage: r.Reference.String()}
			detail := fmt.Sprintf("shares the network of %q, whose update did not apply cleanly earlier in this cycle", peer)
			logger.Warn("apply: stack-skipped", "container", r.Container.Name, "peer", peer, "reason", detail, "dry_run", rec.dryRun)
			rec.record(r, store.ActionStackSkipped, api.EventApplyStackSkipped, detail)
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
			if err := u.CheckDependents(ctx, r.Container.ID); err != nil {
				// The real run would refuse this update: report the hold.
				detail := dependentsHoldReason(err)
				out[r.Container.Name] = applyOutcome{Blocked: true, HoldReason: detail, OldImage: r.Container.Image, NewImage: r.Reference.String()}
				logger.Warn("apply (dry-run): would be blocked", "container", r.Container.Name, "reason", detail)
				rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, detail)
				continue
			}
			out[r.Container.Name] = applyOutcome{Success: true, NewImage: r.Reference.String(), OldImage: r.Container.Image}
			logger.Info("apply (dry-run): would apply", "container", r.Container.Name, "image", r.Container.Image, "level", r.Assessment.Level.String(), "snapshot_target", c.opts.SnapshotTarget,
				"pre_update_hook", c.opts.PreUpdateHook, "post_update_hook", c.opts.PostUpdateHook, "rollback_hook", c.opts.RollbackHook)
			rec.st.Audit(store.AuditEvent{Action: store.ActionApplied, Container: r.Container.Name, Image: r.Container.Image, Level: r.Assessment.Level, Digest: r.RegistryDigest, Detail: "dry-run"})
			continue
		}
		applyU := u
		if c.pinned {
			applyU = withPinnedVerifier(u)
		}
		oc := applyOne(ctx, idmap.substitute(r), applyU, rec, c.opts)
		if oc.Success {
			idmap.learn(r.Container.ID, oc)
		}
		out[r.Container.Name] = oc
		if oc.NotStarted {
			continue
		}
		metrics.IncApply(applyMetricOutcome(oc))
		if oc.Blocked && !oc.Success {
			// Refused without touching anything: record it now, as phase 1
			// does, so a crash later in this phase cannot lose it. The
			// final write below records it again with the rest.
			rememberHolds(rec.st, []store.StackHoldRecord{{
				ContainerID: r.Container.ID, ContainerName: r.Container.Name, ComposeProject: c.project,
				RegistryDigest: r.RegistryDigest, Kind: "apply-refused", Reason: oc.HoldReason,
			}}, nil, time.Time{}, logger)
		}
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
	if !rec.dryRun {
		// Phase 2 holds too: an update the updater refused without touching
		// anything (verify-before-pull, shared-network dependents) is
		// reported Blocked and stack-skips its peers like any hold. An
		// update stack-skipped behind a remembered or memory-held peer holds
		// its own depends-on dependents and network sharers this cycle, so
		// it is remembered as well: when its scan errors next, a dependency
		// chain must not apply around it. A skip behind a crash loop, a
		// hold-only peer or a failure this cycle is not recorded (and not
		// cleared): those hold live, and an incomplete scan behind them is
		// held live too (above), so one crash loop does not freeze a
		// container whose registry lookup always fails.
		remembered := make(map[string]bool, len(holds))
		for _, h := range holds {
			remembered[h.ContainerName] = true
		}
		for name := range memHeld {
			remembered[name] = true
		}
		for _, c := range candidates {
			// Held before phase 2 (c.held) is remembered already, or is not a
			// stack hold at all (bulwark's own container).
			if oc, ok := out[c.r.Container.Name]; ok && c.held == nil && oc.Blocked && !oc.Success && !remembered[c.r.Container.Name] {
				remember(c.r, c.project, "apply-refused", oc.HoldReason)
				remembered[c.r.Container.Name] = true
			}
		}
		// One pass in candidate order is enough: a skip names a peer that
		// was either held before phase 2 or decided earlier in it.
		for _, c := range candidates {
			oc, ok := out[c.r.Container.Name]
			if !ok || !oc.StackSkipped || remembered[c.r.Container.Name] || !remembered[oc.StackPeer] {
				continue
			}
			remember(c.r, c.project, "stack-skipped", fmt.Sprintf("stack-skipped behind %q", oc.StackPeer))
			remembered[c.r.Container.Name] = true
		}
		for _, c := range candidates {
			if oc, ok := out[c.r.Container.Name]; ok && oc.Success {
				judged[c.r.Container.Name] = c.r
			}
		}
		var cleared []store.StackHoldRef
		for name, r := range judged {
			if remembered[name] {
				continue
			}
			cleared = append(cleared, store.StackHoldRef{ContainerID: r.Container.ID, ContainerName: name, ComposeProject: r.Container.ComposeProject()})
		}
		rememberHolds(rec.st, holds, cleared, evalStart, logger)
	}
	return out
}

// trustVerdict runs the deploy-time trust gate (P0) on one eligible update,
// or returns nil when no gate runs. A pinned (human-approved) digest is
// evaluated with the signature axis downgraded from block to warn: the human
// review stands in for the publisher's signature, while the vulnerability
// and provenance axes still enforce. Eligibility already required a blocking
// vulnerability scan, so a nil or disabled gate never reaches the apply.
func trustVerdict(ctx context.Context, r scanner.Result, gate *verify.Gate, tier applyTier, rec applyRecorder, metrics *api.Metrics) *verify.Verdict {
	if gate == nil || !gate.Policy.Enabled {
		return nil
	}
	evalGate := gate
	if tier == tierPinned {
		evalGate = pinnedGate(gate)
	}
	v := evalGate.Evaluate(ctx, verify.Input{PinnedRef: pinnedRef(r), Labels: r.Container.Labels})
	// The metric counts verdicts evaluated, including for an update that is
	// later held or stack-skipped; dry-run counts none.
	if !rec.dryRun {
		metrics.IncVerdict(string(v.Decision))
	}
	return &v
}

// signatureVerified reports whether the gate verified a trusted signature.
func signatureVerified(v *verify.Verdict) bool {
	return v != nil && v.Signature.Evaluated && v.Signature.Verified && v.Signature.Err == nil
}

// prepareApply runs the checks that can hold one eligible update before
// any container is touched: the deploy-time trust gate's verdict and the
// snapshot target. It returns the apply options, or a held outcome.
func prepareApply(ctx context.Context, r scanner.Result, u *updater.Updater, rec applyRecorder, verdict *verify.Verdict, overrides snapshotOverrideLookup, tier applyTier) applyCandidate {
	logger := rec.logger
	c := applyCandidate{r: r, pinned: tier == tierPinned}
	hold := func(oc applyOutcome) applyCandidate {
		oc.OldImage = r.Container.Image
		oc.NewImage = pinnedRef(r)
		c.held = &oc
		return c
	}
	// The deploy-time trust gate's verdict (nil when no gate runs): see
	// trustVerdict.
	if verdict != nil {
		switch verdict.Decision {
		case verify.DecisionBlock:
			detail := verdict.Summary()
			logger.Warn("apply: blocked by trust gate", "container", r.Container.Name, "image", r.Container.Image, "reason", detail, "dry_run", rec.dryRun)
			rec.record(r, store.ActionApplyBlocked, api.EventApplyBlocked, detail)
			return hold(applyOutcome{Blocked: true})
		case verify.DecisionBreakGlass:
			// Never an unscanned digest: the gate itself refuses a
			// break-glass when the vulnerability scan errored, in any mode
			// (Decision C), so this verdict always follows a real scan.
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

// notStartedOutcome is the outcome of an update a cancelled cycle never
// started.
func notStartedOutcome(r scanner.Result) applyOutcome {
	return applyOutcome{NotStarted: true, OldImage: r.Container.Image, NewImage: r.Reference.String()}
}

// notStartedOnCancel, in a real (not dry-run) apply phase whose context has
// ended, adds r as a not-started candidate and reports true.
func notStartedOnCancel(ctx context.Context, rec applyRecorder, r scanner.Result, project string, candidates *[]applyCandidate) bool {
	if rec.dryRun || ctx.Err() == nil {
		return false
	}
	rec.logger.Info("apply: not started, the cycle was cancelled", "container", r.Container.Name, "reason", ctx.Err())
	oc := notStartedOutcome(r)
	*candidates = append(*candidates, applyCandidate{r: r, project: project, held: &oc})
	return true
}

// applyMetricOutcome maps an attempted apply to the fixed /metrics outcome
// vocabulary (bounded label cardinality).
func applyMetricOutcome(oc applyOutcome) string {
	switch {
	case oc.Success:
		return "success"
	case oc.RolledBack:
		return "rolled_back"
	case oc.Blocked:
		return "blocked"
	}
	return "failed"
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
		Outcome:    res.Outcome,

		NewContainerID: res.NewContainerID,
		Dependents:     res.Dependents,
	}
	if res.DependentsBlocked {
		// Nothing was touched: a hold re-evaluated every cycle, not a failure.
		oc.Blocked = true
		oc.HoldReason = dependentsHoldReason(res.Err)
	}
	if res.VerifyBlocked {
		// The updater's own verify-before-pull refused the image: nothing
		// was touched. Report it as a hold (deduped), not a failure alarm.
		oc.Blocked = true
		oc.HoldReason = "verify-before-pull: " + notifier.FailureReason(res.Err)
	}
	// interrupted: the cycle was cancelled (shutdown drain, trigger timeout)
	// and the update ended before it touched any container (OutcomeFailed:
	// inspect, verify, hook, pull or snapshot). Whatever its error, it is no
	// verdict on the image (a cancelled verify reads as a block, a killed
	// hook as a hook failure): no failure memory, no remembered hold.
	interrupted := res.Outcome == updater.OutcomeFailed && ctx.Err() != nil
	if interrupted && !res.PreUpdateHookRan {
		// Nothing ran and nothing changed: not started. See
		// applyOutcome.NotStarted.
		logger.Info("apply: not started, the cycle was cancelled before the container was touched", "container", r.Container.Name, "reason", res.Err)
		return notStartedOutcome(r) // not a hold either (a cancelled verify reads as a block)
	}
	if interrupted {
		// The pre-update hook ran (drained connections, set a maintenance
		// mode) and no rollback hook follows: the operator must hear about
		// it. Reported as a failure, never as a hold.
		oc.Blocked, oc.HoldReason, oc.Interrupted = false, "", true
		oc.Err = fmt.Errorf("interrupted by shutdown or the trigger deadline after the pre-update hook ran, before the container was touched: %w", res.Err)
		res.VerifyBlocked, res.DependentsBlocked = false, false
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
		if len(res.Dependents) > 0 {
			ev.Detail += "; re-attached shared-network dependents: " + dependentNames(res.Dependents)
		}
		for _, w := range res.Warnings {
			ev.Detail += "; WARNING: " + w
			logger.Warn("apply: "+w, "container", r.Container.Name)
		}
		liveType = api.EventApplySuccess
		logger.Info("apply: success", "container", r.Container.Name, "new_id", res.NewContainerID, "snapshot_retained", res.SnapshotRetained)
	case oc.RolledBack:
		ev.Action = store.ActionRolledBack
		if res.Err != nil {
			ev.Detail = res.Err.Error()
		}
		liveType = api.EventApplyRolledBack
		logger.Warn("apply: rolled back", "container", r.Container.Name, "err", res.Err)
	case res.DependentsBlocked:
		// Nothing was touched: a hold, not a failure. (VerifyBlocked keeps
		// its established failed audit action; a test pins it.)
		ev.Action = store.ActionApplyBlocked
		ev.Detail = oc.HoldReason
		liveType = api.EventApplyBlocked
		logger.Warn("apply: blocked", "container", r.Container.Name, "reason", oc.HoldReason)
	default:
		ev.Action = store.ActionAppliedFailed
		if oc.Err != nil {
			ev.Detail = oc.Err.Error()
		}
		liveType = api.EventApplyFailed
		logger.Error("apply: failed", "container", r.Container.Name, "err", res.Err)
	}
	rec.st.Audit(ev)
	if !interrupted {
		recordFailure(r, rec, oc, res, ev.Detail)
	}
	rec.bus.Publish(api.Event{
		Type:      liveType,
		Container: r.Container.Name,
		Image:     r.Container.Image,
		Detail:    ev.Detail,
	})
	return oc
}

// applyTier says why a scan result may auto-apply.
type applyTier int

const (
	// tierHold: not eligible. The update stays REVIEW (or BREAKING) and
	// waits for a human.
	tierHold applyTier = iota
	// tierPinned: a human approved (pinned) this exact digest, after any
	// earlier failure of it. The pin stands in for the signature axis.
	tierPinned
	// tierSigned: a SAFE, unpinned update that may apply only if the trust
	// gate verifies a trusted signature in block mode.
	tierSigned
	// tierFailedHold: held because this digest failed or rolled back before
	// and was not approved again. Its compose peers must stay skipped.
	tierFailedHold
)

// applyEligibility implements maintainer decision C (scan every update, pin
// only after a human review, unpinned never auto-applies) and the failed-apply
// memory (a digest that failed or rolled back is held until a human approves
// it again). The rules, in order:
//
//   - No registry digest, BREAKING (or unknown) level, or no store (nothing could be pinned or remembered): hold.
//   - Failure or approval state that cannot be read: hold (fail closed).
//   - A human rejected the digest: hold (even a signed SAFE update).
//   - The digest failed before: hold, unless approved again after the failure.
//   - No blocking vulnerability scan on the gate: hold. "Scan every update"
//     comes first; without a scanner --apply only notifies.
//   - Approved (SAFE or REVIEW): pinned.
//   - SAFE, unapproved, and the gate can verify signatures in block mode
//     against a trusted identity or key: signed (still subject to the gate).
//   - Everything else: hold. That includes every unpinned update when verify
//     is off or trusts no publisher.
//
// Unusable bulwark.* labels are checked by runApplyPhase after this, so a
// label problem is reported as a hold only on an update that would
// otherwise auto-apply.
//
// The returned string explains a hold that an operator would not expect
// (empty for BREAKING and for ordinary REVIEW updates awaiting approval).
func applyEligibility(r scanner.Result, st *store.Store, gate *verify.Gate) (applyTier, string) {
	level := r.Assessment.Level
	if level != types.RiskSafe && level != types.RiskReview {
		return tierHold, "" // BREAKING (and anything unknown) never auto-applies
	}
	if r.RegistryDigest == "" {
		return tierHold, whyNoDigest
	}
	if st == nil {
		return tierHold, whyNoStore
	}
	// The failure memory is keyed by digest: a digest that failed on any
	// container is held for this one too, and renaming or recreating the
	// container does not shed the hold.
	failed, err := st.LookupFailedDigest(r.RegistryDigest)
	if err != nil {
		return tierHold, whyFailedUnreadable + err.Error()
	}
	// The in-memory backstop holds failures that could not be written; the
	// newer of the two wins, so an older stored failure plus a re-approval
	// can never mask a newer unrecorded one.
	if mem := unrecordedFailures.lookupDigest(r.RegistryDigest); mem != nil && (failed == nil || mem.FailedAt.After(failed.FailedAt)) {
		failed = mem
	}
	dec, err := latestDecision(r, st)
	if err != nil {
		return tierHold, whyApprovalUnreadable + err.Error()
	}
	if dec != nil && dec.Decision == store.DecisionRejected {
		if failed != nil {
			// Still a held failed dependency: keep its stack skipped.
			return tierFailedHold, "rejected by a human after it failed"
		}
		return tierHold, "rejected by a human" // a veto holds even a signed SAFE update
	}
	approved := dec != nil && dec.Decision == store.DecisionApproved
	if (approved || level == types.RiskSafe) && !vulnScanActive(gate) {
		// "Scan every update": nothing auto-applies unless a blocking
		// vulnerability scan runs on it. Without one, --apply only notifies.
		return tierHold, whyNoVulnScan
	}
	if failed != nil {
		if approved && dec.DecidedAt.After(failed.FailedAt) {
			return tierPinned, ""
		}
		what := "failed"
		if failed.RolledBack {
			what = "rolled back"
		}
		where := ""
		if failed.ContainerName != "" && failed.ContainerName != r.Container.Name {
			where = " on container " + failed.ContainerName
		}
		return tierFailedHold, fmt.Sprintf("this digest %s%s at %s; approve it again to retry", what, where, failed.FailedAt.UTC().Format(time.RFC3339))
	}
	if approved {
		return tierPinned, ""
	}
	if level == types.RiskSafe {
		if signatureGateActive(gate) {
			return tierSigned, ""
		}
		return tierHold, "SAFE but not pinned, and no trusted signature can be verified (verify off, or no signature identity or key in block mode); approve it to apply"
	}
	return tierHold, "" // REVIEW awaiting approval: the ordinary queue
}

// Hold reasons from applyEligibility that mean its state could not be
// judged (unknownEligibility): such a hold must not clear a stack-hold
// record.
const (
	whyNoDigest           = "no registry digest: the update cannot be pinned or verified"
	whyNoStore            = "no data store: approvals (pins) and failed updates cannot be recorded"
	whyFailedUnreadable   = "failed-update memory unreadable: "
	whyApprovalUnreadable = "approval state unreadable: "
	whyNoVulnScan         = "no blocking vulnerability scan configured (verify.vuln.block_threshold + security.cve_source); --apply only notifies"
)

// unknownEligibility reports whether a tierHold reason means a check could
// not run rather than a definite verdict (BREAKING, REVIEW awaiting
// approval, rejected, unsigned SAFE).
func unknownEligibility(why string) bool {
	for _, p := range []string{whyNoDigest, whyNoStore, whyFailedUnreadable, whyApprovalUnreadable, whyNoVulnScan} {
		if strings.HasPrefix(why, p) {
			return true
		}
	}
	return false
}

// unrecordedFailures backstops the failed-apply memory for the life of the
// process: a failure whose record could not be written (disk full, read-only
// data dir) is still not retried until a human approves the digest again.
// Like the store, it holds by digest and finds a container's own failures by
// ID or name.
var unrecordedFailures = &failureBackstop{}

type failureBackstop struct {
	mu   sync.Mutex
	recs []store.FailedApplyRecord
}

func (b *failureBackstop) add(rec store.FailedApplyRecord) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recs = append(b.recs, rec)
}

// reset clears the backstop (tests).
func (b *failureBackstop) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recs = nil
}

// lookupDigest returns the newest unrecorded failure of digest, or nil.
func (b *failureBackstop) lookupDigest(digest string) *store.FailedApplyRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	var newest *store.FailedApplyRecord
	for i := range b.recs {
		if b.recs[i].RegistryDigest == digest && (newest == nil || b.recs[i].FailedAt.After(newest.FailedAt)) {
			rec := b.recs[i]
			newest = &rec
		}
	}
	return newest
}

// forContainer returns the unrecorded failures on the container with the
// given ID or name.
func (b *failureBackstop) forContainer(id, name string) []store.FailedApplyRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []store.FailedApplyRecord
	for _, r := range b.recs {
		if (id != "" && r.ContainerID == id) || (name != "" && r.ContainerName == name) {
			out = append(out, r)
		}
	}
	return out
}

// withFailedHolds returns subset plus every result in all that is held by
// the failure memory. Those are never applied, but passing them to the apply
// phase lets it stack-skip their compose dependents when only a subset (the
// urgent updates outside the maintenance window) is being applied.
func withFailedHolds(subset, all []scanner.Result, st *store.Store, gate *verify.Gate) []scanner.Result {
	return carryPeers(subset, all, st, gate, false)
}

// withPeerHolds is withFailedHolds for a per-image trigger (ApplyOnly): the
// unselected containers are not evaluated by phase 1 (that would write audit
// entries and call the trust gate for containers nobody selected), so every
// unselected peer with an update that a full cycle might apply rides along
// as HoldOnly. The apply phase never applies it and treats it as a hold for
// its compose project and its bulwark.depends-on neighbours, in either
// direction: the selected container applies only when no such peer could
// hold it. Peers a full cycle never holds on (BREAKING or REVIEW awaiting
// approval, monitor-only, no update) are not carried.
func withPeerHolds(subset, all []scanner.Result, st *store.Store, gate *verify.Gate) []scanner.Result {
	return carryPeers(subset, all, st, gate, true)
}

func carryPeers(subset, all []scanner.Result, st *store.Store, gate *verify.Gate, holdOnly bool) []scanner.Result {
	in := make(map[string]bool, len(subset))
	for _, r := range subset {
		in[r.Container.Name] = true
	}
	out := append([]scanner.Result(nil), subset...)
	for _, r := range all {
		if in[r.Container.Name] {
			continue
		}
		if r.SkippedRestarting() {
			out = append(out, r) // a restarting container holds its stack
			continue
		}
		if r.Skipped {
			continue
		}
		if incompleteScan(r) {
			// Never applied. Carried always: the apply phase decides whether
			// it holds (from memory, or live behind a held peer), and either
			// way its dependents in the subset must see it.
			if !r.MonitorOnly {
				out = append(out, r)
			}
			continue
		}
		if r.MonitorOnly {
			continue
		}
		if st != nil && rememberedHold(r, st) != "" {
			// Held when it was last evaluated, and outside the subset this
			// cycle does not re-judge it: it rides along as a hold, never
			// applied or evaluated.
			r.HoldOnly = true
			out = append(out, r)
			continue
		}
		if !r.HasUpdate() || r.Assessment == nil {
			continue
		}
		tier, _ := applyEligibility(r, st, gate)
		switch {
		case tier == tierFailedHold:
			out = append(out, r)
		case holdOnly && tier != tierHold && !(r.Deferred() && tier != tierPinned):
			// A cooldown-deferred peer is not a hold in a full cycle
			// either (it waits; it holds nothing), so it is not carried.
			r.HoldOnly = true
			out = append(out, r)
		}
	}
	return out
}

// erroredScanHoldLookback is how many recorded scans are read back to find a
// container's last known candidate digest.
const erroredScanHoldLookback = 20

// erroredScanHold decides whether a container whose scan errored this cycle
// (so no candidate digest is known) is still a held dependency. It holds
// whenever a cycle where the scan succeeded did, or would now:
//
//   - Its last good scan in history (the newest recorded row for this
//     container ID or name that did not error, within the lookback) gives
//     its candidate digest. Unless that digest is what runs now,
//     applyEligibility judges it, so a digest that failed on ANY container
//     holds this one too, and only a re-approval after the failure releases
//     it.
//
//   - Its own failure records (stored or in the in-memory backstop) hold too,
//     unless the digest is what runs now, a human approved it again after the
//     failure, or the failure is older than that last good scan (which then
//     already reflects it). A failure recorded after the scan history was
//     last written (a crash before the scan was recorded, or another process)
//     therefore still holds. Recreating the container releases nothing.
//
//   - Any other hold it carried when it was last evaluated (stack-hold
//     memory, see rememberHolds: trust-gate block, snapshot hold, unusable
//     labels, an apply the updater refused untouched, a stack-skip) keeps
//     holding until a cycle evaluates it again
//     and does not hold it. Nothing it changes since (a new approval, a fixed
//     label) releases it while its scan errors: the check that would re-judge
//     it cannot run.
//
// Unreadable failure, approval, history or hold state holds (fail closed). A
// container with no candidate, no failure and no hold on record holds
// nothing, so a locally built image whose registry lookup always fails does
// not freeze its stack. The returned reason is empty when it is not held.
func erroredScanHold(r scanner.Result, st *store.Store, gate *verify.Gate, hist *scanHistory) string {
	if st == nil {
		return ""
	}
	cause := notifier.FailureReason(r.Err)
	if r.Err == nil {
		cause = "running or registry digest unknown"
	}
	last, err := hist.lastGood(r.Container.ID, r.Container.Name)
	if err != nil {
		return fmt.Sprintf("scan failed (%s) and scan history is unreadable: %v", cause, err)
	}
	if last != nil && last.row.UpdateAvailable && last.row.RegistryDigest != "" && last.row.RegistryDigest != r.LocalDigest {
		probe := r
		probe.Err = nil
		probe.RegistryDigest = last.row.RegistryDigest
		probe.Assessment = &types.RiskAssessment{Level: last.row.Level}
		// Read errors hold here explicitly (applyEligibility reports them as
		// an ordinary hold, which is not a failed hold).
		if _, err := st.LookupFailedDigest(probe.RegistryDigest); err != nil {
			return fmt.Sprintf("scan failed (%s) and the failed-update memory is unreadable: %v", cause, err)
		}
		if _, err := latestDecision(probe, st); err != nil {
			return fmt.Sprintf("scan failed (%s) and the approval state is unreadable: %v", cause, err)
		}
		if tier, why := applyEligibility(probe, st, gate); tier == tierFailedHold {
			return fmt.Sprintf("scan failed (%s); its last known update %s is held: %s", cause, probe.RegistryDigest, why)
		}
	}
	recs, err := st.FailedAppliesForContainer(r.Container.ID, r.Container.Name)
	if err != nil {
		return fmt.Sprintf("scan failed (%s) and the failed-update memory is unreadable: %v", cause, err)
	}
	recs = append(recs, unrecordedFailures.forContainer(r.Container.ID, r.Container.Name)...)
	for _, f := range recs {
		if f.RegistryDigest == r.LocalDigest {
			continue // that digest is running now
		}
		if last != nil && f.FailedAt.Before(last.at) {
			continue // the last good scan came after it and was judged above
		}
		probe := r
		probe.RegistryDigest = f.RegistryDigest
		dec, derr := latestDecision(probe, st)
		if derr != nil {
			return fmt.Sprintf("scan failed (%s) and the approval state is unreadable: %v", cause, derr)
		}
		if dec != nil && dec.Decision == store.DecisionApproved && dec.DecidedAt.After(f.FailedAt) {
			continue // approved again after the failure
		}
		what := "failed"
		if f.RolledBack {
			what = "rolled back"
		}
		return fmt.Sprintf("scan failed (%s), and its update to %s %s at %s and was not approved again",
			cause, f.RegistryDigest, what, f.FailedAt.UTC().Format(time.RFC3339))
	}
	// Any other hold (trust gate, snapshot, labels, crash-looping) it carried
	// when it was last evaluated keeps holding: the scan that could re-judge
	// it did not run, and a check that cannot run never releases a hold.
	if why := rememberedHold(r, st); why != "" {
		return fmt.Sprintf("scan failed (%s), and %s", cause, why)
	}
	return ""
}

// rememberedHold returns why r was held when it was last evaluated (the
// stack-hold memory, file or in-process backstop), or "" when it was not.
// Unreadable memory is a hold (fail closed).
func rememberedHold(r scanner.Result, st *store.Store) string {
	project := r.Container.ComposeProject()
	holds, err := st.StackHoldsForContainer(r.Container.ID, r.Container.Name, project)
	if err != nil {
		return fmt.Sprintf("the stack-hold memory is unreadable: %v", err)
	}
	holds = append(holds, unrecordedHolds.forContainer(st, r.Container.ID, r.Container.Name, project)...)
	if len(holds) > 0 {
		h := holds[0]
		return fmt.Sprintf("it was held when last evaluated at %s: %s", h.HeldAt.UTC().Format(time.RFC3339), h.Reason)
	}
	return ""
}

type scanStartKey struct{}

// withScanStart records when the scan whose results an apply phase judges
// started (wall clock), so the phase never clears a hold recorded after it.
func withScanStart(ctx context.Context, t time.Time) context.Context {
	return context.WithValue(ctx, scanStartKey{}, t.UTC())
}

// scanStartFrom returns the scan start recorded in ctx, or now.
func scanStartFrom(ctx context.Context) time.Time {
	if t, ok := ctx.Value(scanStartKey{}).(time.Time); ok && !t.IsZero() {
		return t
	}
	return time.Now().UTC()
}

// rememberHolds records an apply phase's holds in the stack-hold memory (not
// in dry-run) and clears the containers in cleared whose record is older than
// clearBefore (a hold another process recorded meanwhile survives). The
// caller clears only containers it reached a definite, non-hold verdict on;
// anything whose checks could not run keeps what it had. A crash loop is held
// live every cycle it lasts, so it needs no record, and one crash loop does
// not freeze a container whose registry lookup always fails.
//
// A write that fails is kept in the in-process backstop (unrecordedHolds)
// until a later write for those containers succeeds.
func rememberHolds(st *store.Store, holds []store.StackHoldRecord, cleared []store.StackHoldRef, clearBefore time.Time, logger *slog.Logger) {
	now := time.Now().UTC()
	for i := range holds {
		holds[i].HeldAt = now
	}
	// Holds an earlier write could not record go along (with their own
	// time), unless this phase cleared them, so a write that works again
	// persists them before a restart can lose them.
	pending := store.ApplyStackHolds(unrecordedHolds.all(st), nil, cleared, clearBefore)
	if len(holds) == 0 && len(cleared) == 0 && len(pending) == 0 {
		return // nothing to record: no lock, no rewrite
	}
	write := append(pending, holds...) // this phase's holds replace pending ones
	if err := st.UpdateStackHolds(write, cleared, clearBefore); err != nil {
		logger.Error("apply: could not record stack holds; holds are kept in memory for this process only", "err", err, "held", len(holds))
		unrecordedHolds.update(st, holds, cleared, clearBefore)
		return
	}
	unrecordedHolds.forget(st) // the file now holds all of them
}

// incompleteUnclean reports whether name, an unheld incomplete scan
// (incomplete), would not have applied cleanly this cycle had its scan
// succeeded: its compose project is held or failed earlier in phase 2, or
// one of its depends-on dependencies did not apply cleanly, is held, or is
// itself such an incomplete scan.
func incompleteUnclean(name string, incomplete map[string]scanner.Result, out map[string]applyOutcome, held map[string]bool, heldStacks, failedStacks map[string]string, seen map[string]bool) bool {
	r, ok := incomplete[name]
	if !ok || seen[name] {
		return false
	}
	seen[name] = true
	if p := r.Container.ComposeProject(); p != "" {
		_, isHeld := heldStacks[p]
		_, failed := failedStacks[p]
		if isHeld || failed {
			return true
		}
	}
	for _, dep := range r.Dependencies {
		if doc, ok := out[dep]; ok && !doc.Success {
			return true
		}
		if held[dep] || incompleteUnclean(dep, incomplete, out, held, heldStacks, failedStacks, seen) {
			return true
		}
	}
	return false
}

// incompleteScan reports whether r's scan ran but learned too little to
// judge its update: it errored, or (not skipped) its running or registry
// digest is unknown. Such a container is judged from memory
// (erroredScanHold), never as "no update".
func incompleteScan(r scanner.Result) bool {
	if r.Skipped {
		return false
	}
	return r.Err != nil || r.LocalDigest == "" || r.RegistryDigest == ""
}

// unrecordedHolds keeps, per data dir, the holds whose record could not be
// written (disk full, lock timeout, damaged file), so they still hold when
// the container's scan errors later in this process's life. A one-shot
// `scan --apply` loses it on exit.
var unrecordedHolds = &holdBackstop{}

type holdBackstop struct {
	mu   sync.Mutex
	recs map[string][]store.StackHoldRecord // data dir -> holds
}

func holdKey(st *store.Store) string {
	if st == nil {
		return ""
	}
	return st.DataDir
}

func (b *holdBackstop) update(st *store.Store, held []store.StackHoldRecord, cleared []store.StackHoldRef, clearBefore time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.recs == nil {
		b.recs = make(map[string][]store.StackHoldRecord)
	}
	b.recs[holdKey(st)] = store.ApplyStackHolds(b.recs[holdKey(st)], held, cleared, clearBefore)
}

func (b *holdBackstop) forContainer(st *store.Store, id, name, project string) []store.StackHoldRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []store.StackHoldRecord
	for _, e := range b.recs[holdKey(st)] {
		if e.Matches(id, name, project) {
			out = append(out, e)
		}
	}
	return out
}

// all returns every unrecorded hold of st's data dir.
func (b *holdBackstop) all(st *store.Store) []store.StackHoldRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]store.StackHoldRecord(nil), b.recs[holdKey(st)]...)
}

// forget drops st's unrecorded holds once they are written.
func (b *holdBackstop) forget(st *store.Store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.recs, holdKey(st))
}

// reset forgets every in-process hold (tests: simulates a restart).
func (b *holdBackstop) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recs = nil
}

// scanHistory reads recorded scans once per apply phase, on first use, for
// erroredScanHold. A nil *scanHistory reads nothing.
type scanHistory struct {
	st     *store.Store
	loaded bool
	scans  []*store.ScanRecord // newest first
	err    error
}

func newScanHistory(st *store.Store) *scanHistory { return &scanHistory{st: st} }

// goodScan is a container's newest recorded scan row that did not error,
// with the time that scan started.
type goodScan struct {
	row store.ScanResultRecord
	at  time.Time
}

func (h *scanHistory) load() {
	if h.loaded {
		return
	}
	h.loaded = true
	list, err := h.st.ListScans(erroredScanHoldLookback)
	if err != nil {
		h.err = err
		return
	}
	for _, sc := range list {
		full, err := h.st.GetScan(sc.ID)
		if err != nil {
			h.err = err
			return
		}
		h.scans = append(h.scans, full)
	}
}

// lastGood returns the container's (by ID or name) newest recorded scan row
// that did not error or skip, or nil when the lookback has none.
func (h *scanHistory) lastGood(id, name string) (*goodScan, error) {
	if h == nil || h.st == nil {
		return nil, nil
	}
	h.load()
	if h.err != nil {
		return nil, h.err
	}
	for _, sc := range h.scans {
		for _, row := range sc.Results {
			if (id == "" || row.ContainerID != id) && row.ContainerName != name {
				continue
			}
			if row.Error != "" || row.Skipped || row.LocalDigest == "" || row.RegistryDigest == "" {
				continue // learned nothing about its candidate (see incompleteScan)
			}
			return &goodScan{row: row, at: sc.StartedAt}, nil
		}
	}
	return nil, nil
}

// latestDecision returns the most recent approval decision for r's container
// and digest. Records are keyed by container name today (queue approve, the
// API); the container-ID key is checked too, and the newer decision wins so a
// re-approval is never shadowed by an older record under the other key.
func latestDecision(r scanner.Result, st *store.Store) (*store.ApprovalRecord, error) {
	byName, err := st.LookupDecision(store.ApprovalKey{ContainerID: r.Container.Name, RegistryDigest: r.RegistryDigest})
	if err != nil {
		return nil, err
	}
	if r.Container.ID == "" || r.Container.ID == r.Container.Name {
		return byName, nil
	}
	byID, err := st.LookupDecision(store.ApprovalKey{ContainerID: r.Container.ID, RegistryDigest: r.RegistryDigest})
	if err != nil {
		return nil, err
	}
	switch {
	case byID == nil:
		return byName, nil
	case byName == nil:
		return byID, nil
	case byID.DecidedAt.After(byName.DecidedAt):
		return byID, nil
	default:
		return byName, nil
	}
}

// vulnScanActive reports whether the gate runs a blocking vulnerability scan
// on every candidate. A configured axis whose source is missing or errors
// blocks the apply (fail closed), so this only needs the policy.
func vulnScanActive(gate *verify.Gate) bool {
	if gate == nil || !gate.Policy.Enabled {
		return false
	}
	v := gate.Policy.Vuln
	return v.Mode == verify.ModeBlock && v.BlockThreshold != cve.SeverityUnknown
}

// signatureGateActive reports whether the gate can VERIFY a trusted signature
// and enforces it: enabled, signature axis in block mode, a verifier wired,
// and at least one trusted identity or key.
func signatureGateActive(gate *verify.Gate) bool {
	if gate == nil || !gate.Policy.Enabled || gate.Signature == nil {
		return false
	}
	sp := gate.Policy.Signature
	return sp.Mode == verify.ModeBlock && (len(sp.Identities) > 0 || strings.TrimSpace(sp.Key) != "")
}

// pinnedGate returns a copy of g for a human-pinned digest: a block-mode
// signature axis is downgraded to warn (the pin stands in for the publisher's
// signature, and the miss is still reported as would-block). Every other axis
// is unchanged and still enforces.
func pinnedGate(g *verify.Gate) *verify.Gate {
	pg := *g
	if pg.Policy.Signature.Mode == verify.ModeBlock {
		pg.Policy.Signature.Mode = verify.ModeWarn
	}
	return &pg
}

// withPinnedVerifier returns u, or a shallow copy of u whose verify-before-pull
// gate uses the pinned policy, so the updater's own check agrees with the
// deploy-time gate for a pinned digest. A verifier that is not a *verify.Gate
// is kept as is (fail closed: it may still block).
func withPinnedVerifier(u *updater.Updater) *updater.Updater {
	g, ok := u.Verify.(*verify.Gate)
	if !ok || g == nil {
		return u
	}
	uc := *u
	uc.Verify = pinnedGate(g)
	return &uc
}

// recordFailure remembers a failed or rolled-back digest so the next cycle
// does not stop, snapshot, recreate and restore the service again. It stays
// held until a human approves it again. A verify-before-pull block is not a
// failure of the update itself (nothing was touched) and is re-evaluated
// every cycle. An update interrupted by daemon shutdown (its error is a
// context cancellation, not a timeout) before any rollback is not a verdict
// on the image either. A deadline (e.g. the API-triggered scan timeout)
// still counts.
func recordFailure(r scanner.Result, rec applyRecorder, oc applyOutcome, res updater.Result, detail string) {
	if oc.Success || res.VerifyBlocked || res.DependentsBlocked || (!res.RolledBack && errors.Is(res.Err, context.Canceled)) {
		return
	}
	fr := store.FailedApplyRecord{
		ContainerID:    r.Container.ID,
		ContainerName:  r.Container.Name,
		RegistryDigest: r.RegistryDigest,
		Image:          r.Container.Image,
		RolledBack:     res.RolledBack,
		Detail:         detail,
		FailedAt:       time.Now().UTC(),
	}
	if err := rec.st.RecordFailedApply(fr); err != nil {
		// Keep it in memory so this process still does not retry it.
		unrecordedFailures.add(fr)
		rec.logger.Error("apply: could not record the failed update; held in memory until restart", "container", r.Container.Name, "err", err)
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
