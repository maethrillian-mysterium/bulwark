package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/scheduler"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// scanCycleConfig bundles the shared inputs for one full scan + dispatch +
// record cycle. It's the union of what `bulwark scan` and `bulwark run`
// both need to drive a single iteration of the pipeline.
type scanCycleConfig struct {
	Scanner    *scanner.Scanner
	Dispatcher *notifier.Dispatcher // nil disables notification dispatch
	Store      *store.Store         // nil disables dedup + history
	DedupTTL   time.Duration        // 0 disables dedup silencing
	Updater    *updater.Updater     // nil disables auto-apply
	Apply      bool                 // true to enable auto-apply; requires Updater
	DryRun     bool                 // true to log what would be applied without touching containers
	// MaintenanceWindows, when non-empty, gates the apply phase. The
	// scan + notification pipeline always runs; only mutating the
	// containers is constrained. When the slice is empty, apply runs
	// whenever the rest of the gates allow it (scheduler defaults).
	MaintenanceWindows []scheduler.Window
	// DigestBuffer, when non-nil, enables digest mode: non-urgent
	// notifications (everything except BREAKING / rolled-back /
	// stack-skipped / synthetic) are queued for later flush instead of
	// being dispatched immediately. The flush runs out-of-band via
	// flushDigest on its own cron schedule.
	DigestBuffer *notifier.DigestBuffer
	// Events, when set, drives the dashboard's live-updates SSE
	// stream. nil disables event publication entirely (no event
	// bus, no SSE endpoint — same as a deployment that hasn't yet
	// had Phase 16f wired into its run.go).
	Events *api.EventBus
	// SnapshotOverrides is the per-container UI-set override lookup
	// used by the apply pipeline. nil-safe; a daemon without a
	// configstore falls back to label-driven precedence.
	SnapshotOverrides snapshotOverrideLookup
	// Gate is the deploy-time trust gate. nil disables verification (zero
	// behavior change); a passing verdict lets eligible updates apply.
	Gate *verify.Gate
	// Metrics receives verdict counters; nil-safe.
	Metrics *api.Metrics
	// ApplyOnly, when non-nil, limits the APPLY phase to results it accepts
	// (a per-image API trigger). The scan, notifications and history still
	// cover every container. Unselected peers are never applied, but one that
	// is failed-held, restarting or has an apply-eligible update (whose trust
	// gate, labels and snapshot target are NOT evaluated for it) holds the
	// selected container's compose project and bulwark.depends-on
	// neighbours: fail closed, see withPeerHolds.
	// nil is today's behaviour: every eligible update applies.
	ApplyOnly func(scanner.Result) bool
	// RecoveryReady, when non-nil, is asked before the apply phase whether
	// startup recovery has succeeded (retrying it if not). A false answer
	// holds the whole apply phase, fail closed: nothing is applied on top of
	// a half-updated container. The scan and notifications still run.
	RecoveryReady func(context.Context) bool
	Now           func() time.Time // injected for deterministic tests
	Logger        *slog.Logger
	All           bool // include stopped containers
}

// scanCycleResult holds everything callers want to render afterwards. We
// expose it as a struct (not just (results, dispatch) tuples) so the daemon
// loop can also surface a digest in its periodic log lines.
type scanCycleResult struct {
	Results          []scanner.Result
	Dispatch         []notifier.DispatchResult
	Dispatched       []notifier.Event        // events handed to the dispatcher this cycle (not digest-buffered)
	DedupSilenced    int                     // events suppressed by TTL silencing
	ApprovalSilenced int                     // events suppressed by an existing user decision
	DigestQueued     int                     // events buffered for later digest flush
	Applies          map[string]applyOutcome // keyed by container name
	// ApplyGated is true when --apply was set but the maintenance-window
	// filter blocked the apply phase. Surfaced so callers can render a
	// clear "outside window" message instead of "nothing eligible".
	ApplyGated bool
	// OutsideWindow is true when a maintenance window is configured and the
	// cycle ran outside it (whether it applied urgent updates or nothing).
	// Such a cycle never prunes retained snapshots.
	OutsideWindow bool
	StartedAt     time.Time
	FinishedAt    time.Time
	// RecordErr is set when the scan could not be persisted to the store.
	RecordErr error
}

// cycleHealthError decides whether a completed cycle counts as broken for the
// dead-man ping (nil: send the success ping). Exactly these rules:
//
//   - the scan itself failed (listing containers): err is returned;
//   - every non-skipped result has a scan error (and at least one exists):
//     the registry or docker side is down;
//   - an apply ended rollback_failed or stop_failed_restored (the service
//     may be down, or the update machinery could not stop the old container);
//   - the scan could not be recorded to the store;
//   - notifications were dispatched but delivered nowhere: every channel that
//     was handed events failed, so no channel delivered anything. A
//     failure-class event (rollback, failed apply, trust-gate hold) bypasses
//     every channel's min_level, so it is attempted on all channels and is
//     undelivered exactly in that case. No configured notifier, nothing to
//     dispatch, or channels that merely filtered the events out is healthy.
//
// Partial per-container registry errors alone are healthy (they are logged)
// so one flaky private registry does not page; a good rollback is healthy
// (it is notified separately).
func cycleHealthError(res scanCycleResult, err error) error {
	if err != nil {
		return err
	}
	scanned, errored := 0, 0
	for _, r := range res.Results {
		if r.Skipped {
			continue
		}
		scanned++
		if r.Err != nil {
			errored++
		}
	}
	if scanned > 0 && errored == scanned {
		return fmt.Errorf("every scanned container errored (%d)", errored)
	}
	for name, oc := range res.Applies {
		if oc.Outcome == updater.OutcomeRollbackFailed || oc.Outcome == updater.OutcomeStopFailedRestored {
			return fmt.Errorf("apply of %s ended %s", name, oc.Outcome)
		}
	}
	if res.RecordErr != nil {
		return fmt.Errorf("scan not recorded: %w", res.RecordErr)
	}
	if err := undeliveredNotifications(res); err != nil {
		return err
	}
	return nil
}

// undeliveredNotifications reports an error when an alarm, or everything the
// cycle dispatched, arrived on no channel. Retries (Event.OnlyChannels) do not
// count: another channel already delivered those alerts, so one dead channel
// does not make every later cycle unhealthy.
func undeliveredNotifications(res scanCycleResult) error {
	delivered, lost, alarms := 0, 0, 0
	for i, e := range res.Dispatched {
		if len(e.OnlyChannels) > 0 {
			continue
		}
		ok, failed := deliveryOf(i, res.Dispatch)
		switch {
		case ok:
			delivered++
		case len(failed) > 0:
			lost++
			if e.IsFailure() {
				alarms++
			}
		}
	}
	if alarms > 0 {
		return fmt.Errorf("%d failure/rollback notification(s) were delivered on no channel", alarms)
	}
	if lost > 0 && delivered == 0 {
		return fmt.Errorf("%d notification(s) were delivered on no channel", lost)
	}
	return nil
}

// runScanCycle executes one full pipeline iteration: scan → events → dedup
// filter → dispatch → mark sent → record history. Used by both the one-shot
// `bulwark scan` command and the recurring scheduler driven by `bulwark run`.
//
// Errors from scan are returned (the caller decides whether to log and
// continue, or fail the process). Notification and history failures are
// logged but never returned — they must not block the next scan from running.
func runScanCycle(ctx context.Context, cfg scanCycleConfig) (scanCycleResult, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	res := scanCycleResult{StartedAt: now()}
	// The apply phase clears no stack hold recorded after this (real clock,
	// not cfg.Now: it is compared with records other processes write).
	applyCtx := withScanStart(ctx, time.Now())
	results, err := cfg.Scanner.Scan(ctx, cfg.All)
	if err != nil {
		res.FinishedAt = now()
		cfg.Store.Audit(store.AuditEvent{
			Action: store.ActionScanRecorded,
			Note:   "scan failed",
			Detail: fmt.Sprintf("errored=true duration_ms=%d", res.FinishedAt.Sub(res.StartedAt).Milliseconds()),
		})
		return res, err
	}
	res.Results = results
	res.FinishedAt = now()

	// Auto-apply qualifying updates BEFORE notifications. This lets us
	// surface "Auto-updated" / "ROLLBACK" notifications instead of
	// double-notifying ("update available" then "applied").
	// considered: the containers the apply phase looked at this cycle (all
	// of them, or the urgent-only subset outside the window). An approved
	// one without an outcome was held and must keep notifying.
	considered := map[string]bool{}
	recoveryHeld := false
	if cfg.Apply && cfg.Updater != nil && cfg.RecoveryReady != nil && !cfg.RecoveryReady(ctx) {
		recoveryHeld = true
		res.ApplyGated = true
		logger.Warn("apply: startup recovery has not succeeded; skipping the apply phase (scan only) until it does")
	}
	if cfg.Apply && cfg.Updater != nil && !recoveryHeld {
		// Maintenance-window gate: when configured, only mutate
		// containers during a permitted window. Scans still run
		// (read-only); notifications still fire so operators see
		// pending work even outside the window.
		applyResults := results
		if len(cfg.MaintenanceWindows) > 0 && !scheduler.AnyActive(now(), cfg.MaintenanceWindows) {
			res.OutsideWindow = true
			// Outside the window we normally skip all mutation. Exception:
			// with AutoApplyUrgentSafe, security-urgent SAFE updates (those
			// closing CRITICAL CVEs) may apply on this tighter schedule —
			// surfacing the security signal is the whole point. Everything
			// else still waits for the window.
			// auto_apply_urgent_safe is read from the scanner's loaded config
			// (opt-in, off by default).
			autoUrgent := cfg.Scanner != nil && cfg.Scanner.Config != nil && cfg.Scanner.Config.Security.AutoApplyUrgentSafe
			urgent := filterUrgentSafe(results)
			if autoUrgent && len(urgent) > 0 {
				logger.Info("apply: outside maintenance window; applying security-urgent SAFE updates only (auto_apply_urgent_safe)",
					"now", now().Format(time.RFC3339),
					"urgent_safe", len(urgent))
				// Carry failed-held peers along (they never apply) so a
				// held failed dependency still stack-skips its urgent
				// dependents.
				applyResults = withFailedHolds(urgent, results, cfg.Store, cfg.Gate)
			} else {
				res.ApplyGated = true
				logger.Info("apply: outside maintenance window; skipping apply phase",
					"now", now().Format(time.RFC3339),
					"windows", len(cfg.MaintenanceWindows))
				applyResults = nil
			}
		}
		if cfg.ApplyOnly != nil && applyResults != nil {
			var selected []scanner.Result
			for _, r := range applyResults {
				if cfg.ApplyOnly(r) {
					selected = append(selected, r)
				}
			}
			logger.Info("apply: per-image trigger limits apply to matching containers",
				"selected", len(selected), "scanned", len(applyResults))
			applyResults = withPeerHolds(selected, applyResults, cfg.Store, cfg.Gate)
		}
		for _, r := range applyResults {
			considered[r.Container.Name] = true
		}
		switch {
		case applyResults == nil:
			// gated — nothing to apply this cycle
		case cfg.DryRun:
			// Dry-run: run the same holds as a real apply, then log what
			// would be applied; synthetic success outcomes only for those,
			// so the notification path renders "Auto-updated" for exactly
			// the updates a real run would attempt.
			res.Applies = applyEligibleDryRun(applyCtx, applyResults, cfg.Updater, cfg.Store, logger, cfg.Gate, cfg.SnapshotOverrides)
		default:
			res.Applies = applyEligibleUpdates(applyCtx, applyResults, cfg.Updater, cfg.Store, cfg.Events, logger, cfg.Gate, cfg.Metrics, cfg.SnapshotOverrides)
		}
	}

	if cfg.Dispatcher != nil && len(cfg.Dispatcher.Notifiers()) > 0 {
		allEvents := notifier.EventsFromScan(results, res.FinishedAt.UTC())
		if len(res.Applies) > 0 {
			adjustEventActions(allEvents, res.Applies)
			allEvents = dropNotStarted(allEvents, res.Applies)
		}

		// Approval decisions take priority — they silence forever, not just
		// within the TTL window. We filter them out first so subsequent steps
		// only see still-pending events.
		afterApproval, approvalSilenced := filterByApproval(cfg.Store, allEvents, res.Applies, considered, logger)
		res.ApprovalSilenced = approvalSilenced

		afterDedup, dedupSilenced := filterByDedup(cfg.Store, afterApproval, cfg.DryRun, res.FinishedAt, cfg.DedupTTL, logger)
		res.DedupSilenced = dedupSilenced

		if len(afterDedup) > 0 {
			toDispatch := afterDedup
			// A cycle whose context ended (shutdown drain, trigger timeout)
			// does not buffer: the digest scheduler may already have stopped
			// and the buffer is lost at exit, so an update finished during
			// the drain would never be reported.
			if cfg.DigestBuffer != nil && ctx.Err() == nil {
				urgent, buffered := notifier.SplitForDigest(afterDedup)
				if len(buffered) > 0 {
					cfg.DigestBuffer.Add(buffered)
					res.DigestQueued = len(buffered)
					logger.Info("digest: events buffered for next flush",
						"count", len(buffered),
						"queue_size", cfg.DigestBuffer.Len())
				}
				toDispatch = urgent
			}
			if len(toDispatch) > 0 {
				res.Dispatched = toDispatch
				dctx, cancel := outcomeDispatchContext(ctx, res.Applies)
				res.Dispatch = cfg.Dispatcher.Dispatch(dctx, toDispatch)
				cancel()
				markSentEvents(cfg.Store, toDispatch, res.Dispatch, res.FinishedAt, logger, interrupted(res.Applies))
				countDispatch(cfg.Metrics, cfg.Dispatcher, res.Dispatch)
			}
		}
	}

	var scanID string
	if cfg.Store != nil {
		rec := buildScanRecord(results, res.Dispatch, res.StartedAt, res.FinishedAt)
		recorded, err := cfg.Store.RecordScan(rec)
		if err != nil {
			logger.Warn("could not persist scan record", "err", err)
			res.RecordErr = err
		} else {
			scanID = recorded.ID
		}
	}

	cfg.Metrics.IncScan()
	cfg.Store.Audit(store.AuditEvent{
		Action: store.ActionScanRecorded,
		Note:   scanID,
		Detail: scanAuditDetail(res),
	})

	cfg.Events.Publish(api.Event{
		Type:   api.EventScanCompleted,
		ScanID: scanID,
		Detail: scanCompletionDetail(res),
	})

	pruneRetainedSnapshots(ctx, cfg, res, logger)
	cleanupSupersededImages(ctx, cfg, res, logger)

	return res, nil
}

// scanAuditDetail is the audit detail of a completed scan: counts by
// classification, per-container scan errors, notification failures and the
// duration. Counts only, never registry error text or channel names.
func scanAuditDetail(res scanCycleResult) string {
	var scanned, skipped, errored, unknown, pending, breaking, review, safe int
	for _, r := range res.Results {
		switch {
		case r.Skipped:
			skipped++
			continue
		case r.Err != nil:
			errored++
			continue
		}
		scanned++
		if r.DigestUnknown() {
			unknown++
		}
		if !r.HasUpdate() || r.Assessment == nil {
			continue
		}
		pending++
		switch r.Assessment.Level.String() {
		case "breaking":
			breaking++
		case "review":
			review++
		case "safe":
			safe++
		}
	}
	dispatchErrs := 0
	for _, d := range res.Dispatch {
		if d.Err != nil {
			dispatchErrs++
		}
	}
	return fmt.Sprintf("errored=%t containers=%d scanned=%d skipped=%d scan_errors=%d unknown=%d pending=%d breaking=%d review=%d safe=%d dispatch_errors=%d duration_ms=%d",
		errored > 0 || res.RecordErr != nil, len(res.Results), scanned, skipped, errored, unknown, pending, breaking, review, safe, dispatchErrs,
		res.FinishedAt.Sub(res.StartedAt).Milliseconds())
}

// countDispatch feeds the /metrics dispatch counters: one count per channel
// that was actually handed events. The label is the channel's kind (ntfy,
// slack, ...), never its operator-chosen name or URL, so cardinality stays
// bounded. nil-safe.
func countDispatch(m *api.Metrics, d *notifier.Dispatcher, results []notifier.DispatchResult) {
	if m == nil {
		return
	}
	kinds := map[string]string{}
	for _, n := range d.Notifiers() {
		kinds[n.Name()] = notifierKind(n)
	}
	for _, r := range results {
		if r.Sent == 0 {
			continue
		}
		kind, ok := kinds[r.Notifier]
		if !ok {
			kind = "unknown"
		}
		m.IncDispatch(kind, r.Err != nil)
	}
}

// notifierKind maps a notifier to a fixed channel-type label.
func notifierKind(n notifier.Notifier) string {
	switch v := n.(type) {
	case *notifier.DiscordNotifier:
		return "discord"
	case *notifier.HomeAssistantNotifier:
		return "homeassistant"
	case *notifier.GenericNotifier:
		return "generic"
	case *notifier.SlackNotifier:
		return "slack"
	case *notifier.TeamsNotifier:
		return "teams"
	case *notifier.NtfyNotifier:
		return "ntfy"
	case *notifier.SMTPNotifier:
		return "smtp"
	case *notifier.ShoutrrrChannel:
		return "shoutrrr:" + v.Service()
	}
	return "unknown"
}

// scanCompletionDetail summarises the cycle's outcome as a one-line
// SSE toast: e.g. "3 pending (1 breaking, 2 review)" or
// "no pending updates". Failed checks are named: they may hide an update.
func scanCompletionDetail(res scanCycleResult) string {
	pending, breaking, review, safe, unknown, failed := 0, 0, 0, 0, 0, 0
	for _, r := range res.Results {
		if r.Err != nil && !r.Skipped {
			failed++
		}
		if r.DigestUnknown() {
			unknown++
		}
		if r.Skipped || r.Err != nil || !r.HasUpdate() || r.Assessment == nil {
			continue
		}
		pending++
		switch r.Assessment.Level.String() {
		case "breaking":
			breaking++
		case "review":
			review++
		case "safe":
			safe++
		}
	}
	open := ""
	if unknown > 0 {
		open += fmt.Sprintf(", %d unknown", unknown)
	}
	if failed > 0 {
		open += fmt.Sprintf(", %d could not be checked", failed)
	}
	if pending == 0 {
		if open != "" {
			return "no pending updates found" + open
		}
		return "no pending updates"
	}
	parts := []string{}
	if breaking > 0 {
		parts = append(parts, fmt.Sprintf("%d breaking", breaking))
	}
	if review > 0 {
		parts = append(parts, fmt.Sprintf("%d review", review))
	}
	if safe > 0 {
		parts = append(parts, fmt.Sprintf("%d safe", safe))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%d pending", pending) + open
	}
	return fmt.Sprintf("%d pending (%s)", pending, strings.Join(parts, ", ")) + open
}

// filterUrgentSafe returns the subset of results that are SAFE-classified and
// carry a CRITICAL-closing security urgency. These are the only updates that
// may bypass the maintenance window when auto_apply_urgent_safe is enabled.
func filterUrgentSafe(results []scanner.Result) []scanner.Result {
	var out []scanner.Result
	for _, r := range results {
		a := r.Assessment
		if a == nil || a.Level != types.RiskSafe || a.Security == nil {
			continue
		}
		if a.Security.Urgency == types.UrgencyUrgent {
			out = append(out, r)
		}
	}
	return out
}

// outcomeDispatchBudget bounds the notification of apply outcomes that is
// sent after the cycle's own context has ended.
const outcomeDispatchBudget = 30 * time.Second

// outcomeDispatchContext is the context the cycle's notifications are sent
// on. An update runs to its end on a detached context even when the cycle's
// context ends (a shutdown drain, a trigger timeout), and its journal entry
// is cleared when it does, so startup recovery will not report it either: a
// cancelled context, before or during the send, would silently drop the
// "updated" or "rolled back" alarm. So when the cycle attempted an update,
// or its context has ended, the send is detached from it. While the cycle's
// context lives the send is bounded only as before (each channel's own
// timeouts); once it ends the send has outcomeDispatchBudget left.
func outcomeDispatchContext(ctx context.Context, applies map[string]applyOutcome) (context.Context, context.CancelFunc) {
	detach := ctx.Err() != nil // a cycle that ended still reports what it found
	for _, oc := range applies {
		if oc.Outcome != "" && !oc.NotStarted {
			detach = true
			break
		}
	}
	if !detach {
		return ctx, func() {}
	}
	dctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	var (
		mu    sync.Mutex
		timer *time.Timer
	)
	stopWatch := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		timer = time.AfterFunc(outcomeDispatchBudget, cancel)
	})
	return dctx, func() {
		stopWatch()
		mu.Lock()
		if timer != nil {
			timer.Stop()
		}
		mu.Unlock()
		cancel()
	}
}

// dropNotStarted removes the events of updates the cycle was cancelled
// before starting. Sent now they would read "needs review" for an update
// that will auto-apply, and being marked sent they would silence the
// "Auto-updated" notice of the cycle that does apply it.
func dropNotStarted(events []notifier.Event, applies map[string]applyOutcome) []notifier.Event {
	kept := events[:0]
	for _, e := range events {
		if oc, ok := applies[e.Container]; ok && oc.NotStarted {
			continue
		}
		kept = append(kept, e)
	}
	return kept
}

// interrupted reports the events of interrupted updates (see
// applyOutcome.Interrupted), which must not be marked sent: marked, the
// alarm's dedup key would silence the "Auto-updated" notice of the next
// cycle, which retries the update.
func interrupted(applies map[string]applyOutcome) func(notifier.Event) bool {
	return func(e notifier.Event) bool { return applies[e.Container].Interrupted }
}
