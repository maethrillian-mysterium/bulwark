package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// enableCrashSafety wires the apply journal, the cross-process apply lock
// and self-detection into an updater (U10i). The journal and lock live in
// the data directory; without one an interrupted update can only be
// recovered when that is provably safe, so the daemon says so.
func enableCrashSafety(ctx context.Context, u *updater.Updater, dataDir string, lister updater.ContainerLister, logger *slog.Logger) {
	if u == nil {
		return
	}
	lister = sameDaemon(u, lister)
	if dataDir != "" {
		u.Journal = updater.NewFileJournal(dataDir)
		u.LockPath = filepath.Join(dataDir, updater.LockFileName)
	} else {
		logger.Warn("apply: no --data-dir, so updates are not journaled; an update interrupted by a crash or restart is reported at the next start but not recovered automatically")
	}
	if lister != nil {
		id, ambiguous := selfContainerID(ctx, lister, u.Docker)
		if ambiguous != "" {
			logger.Warn("apply: cannot tell which container is bulwark's own; give it the bulwark.enable=false label so it is never updated by itself", "reason", ambiguous)
		}
		if id != "" {
			u.SelfID = id
			logger.Info("apply: running in a container; it is never updated by bulwark itself", "id", shortContainerID(u.SelfID))
		}
	}
}

// runStartupRecovery finishes or undoes updates a crash interrupted
// (U10i, U04 M1) and reports every one through the audit log, the event
// bus and the notification channels. It runs before the first scan. A
// failure to run recovery at all is returned (and logged): the caller must
// not apply anything until a later attempt succeeds (see recoveryGate).
func runStartupRecovery(ctx context.Context, u *updater.Updater, lister updater.ContainerLister, st *store.Store, bus *api.EventBus, dispatch func(context.Context, []notifier.Event) []notifier.DispatchResult, metrics *api.Metrics, logger *slog.Logger) ([]updater.Recovery, error) {
	if u == nil {
		return nil, nil
	}
	if lister = sameDaemon(u, lister); lister == nil {
		return nil, nil
	}
	recs, err := u.Recover(ctx, lister)
	if err != nil {
		logger.Error("startup recovery could not run; check for containers named *"+updater.PreservedSuffix+" by hand", "err", err)
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	events := make([]notifier.Event, 0, len(recs))
	now := time.Now().UTC()
	for _, r := range recs {
		line := recoveryLine(r)
		ev := store.AuditEvent{Container: r.Container, Image: r.OldImage, Detail: line}
		liveType := api.EventApplyFailed
		action := types.ActionFailed
		switch r.Action {
		case updater.RecoveryCompleted:
			ev.Action, liveType, action = store.ActionApplied, api.EventApplySuccess, types.ActionAutoUpdated
			ev.Image = r.NewImage
		case updater.RecoveryRolledBack:
			ev.Action, liveType, action = store.ActionRolledBack, api.EventApplyRolledBack, types.ActionRolledBack
		default:
			ev.Action = store.ActionAppliedFailed
		}
		st.Audit(ev)
		metrics.IncApply(recoveryMetricOutcome(r.Action))
		bus.Publish(api.Event{Type: liveType, Container: r.Container, Image: r.OldImage, Detail: line})
		events = append(events, notifier.Event{
			Container:   r.Container,
			ContainerID: r.OldID,
			Image:       r.OldImage,
			Risk:        types.RiskReview,
			Action:      action,
			From:        r.OldImage,
			To:          r.NewImage,
			Rationale:   line,
			Timestamp:   now,
		})
	}
	if dispatch != nil {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		dispatch(dctx, events)
		cancel()
	}
	return recs, nil
}

// recoveryReportEvery bounds how often a recovery that keeps failing is
// audited and notified: once when it first fails, then at most this often.
const recoveryReportEvery = time.Hour

// recoveryGate holds back every apply phase until startup recovery has
// succeeded. A recovery that cannot run (the Docker daemon not ready, a
// corrupt journal) leaves a half-updated container unexamined; applying on
// top of it, or scanning on as if nothing were wrong, is not safe. Ready
// retries the recovery each time it is asked (once per apply phase, so no
// tight loop) and, while it keeps failing, audits and notifies once an hour.
type recoveryGate struct {
	attempt func(context.Context) error
	report  func(error)
	now     func() time.Time

	mu       sync.Mutex
	ok       bool
	reported time.Time
}

func newRecoveryGate(attempt func(context.Context) error, report func(error)) *recoveryGate {
	return &recoveryGate{attempt: attempt, report: report, now: time.Now}
}

// Ready reports whether recovery has succeeded, running it if not yet.
func (g *recoveryGate) Ready(ctx context.Context) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ok {
		return true
	}
	err := g.attempt(ctx)
	if err == nil {
		g.ok = true
		return true
	}
	if g.reported.IsZero() || g.now().Sub(g.reported) >= recoveryReportEvery {
		g.reported = g.now()
		g.report(err)
	}
	return false
}

// newStartupRecoveryGate wires a recoveryGate for u: each attempt is
// runStartupRecovery, and a failure is audited, published and notified the
// way a failed recovery of one container is.
func newStartupRecoveryGate(u *updater.Updater, lister updater.ContainerLister, st *store.Store, bus *api.EventBus, dispatch func(context.Context, []notifier.Event) []notifier.DispatchResult, metrics *api.Metrics, logger *slog.Logger) *recoveryGate {
	attempt := func(ctx context.Context) error {
		_, err := runStartupRecovery(ctx, u, lister, st, bus, dispatch, metrics, logger)
		return err
	}
	report := func(err error) {
		line := "Startup recovery could not run, so bulwark applies no update until it does. Containers named *" + updater.PreservedSuffix + " may be left from an interrupted update: check them by hand."
		if reason := notifier.FailureReason(err); reason != "" {
			line += " " + reason
			if !strings.HasSuffix(reason, ".") {
				line += "."
			}
		}
		logger.Error("startup recovery has not succeeded; apply is held (scan only)", "err", err)
		st.Audit(store.AuditEvent{Action: store.ActionAppliedFailed, Container: recoveryFailureName, Detail: line})
		metrics.IncApply("failed")
		bus.Publish(api.Event{Type: api.EventApplyFailed, Container: recoveryFailureName, Detail: line})
		if dispatch != nil {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(context.Background()), 30*time.Second)
			dispatch(dctx, []notifier.Event{{
				Container: recoveryFailureName,
				Risk:      types.RiskReview,
				Action:    types.ActionFailed,
				Rationale: line,
				Timestamp: time.Now().UTC(),
			}})
			cancel()
		}
	}
	return newRecoveryGate(attempt, report)
}

// recoveryFailureName stands in for the container name on the audit event
// and notification of a recovery that could not run at all.
const recoveryFailureName = "startup-recovery"

// recoveryMetricOutcome maps a recovery action to the /metrics apply outcome
// vocabulary shared with normal applies.
func recoveryMetricOutcome(a updater.RecoveryAction) string {
	switch a {
	case updater.RecoveryCompleted:
		return "success"
	case updater.RecoveryRolledBack:
		return "rolled_back"
	}
	return "failed"
}

// recoveryLine is the one-line, channel-safe description of a recovery.
// Error text goes through notifier.FailureReason (scrubbed, truncated).
func recoveryLine(r updater.Recovery) string {
	var b strings.Builder
	if r.Journaled {
		b.WriteString("Startup recovery: bulwark stopped part way through updating this container. ")
	} else {
		b.WriteString("Startup recovery: found the container left over from an earlier update under its " + updater.PreservedSuffix + " name, with no record of that update. ")
	}
	switch r.Action {
	case updater.RecoveryCompleted:
		b.WriteString("The new container had passed its health check; the update was completed.")
	case updater.RecoveryRolledBack:
		if r.Journaled {
			b.WriteString("The update was undone and the old container is running again.")
		} else {
			b.WriteString("It was renamed back and is running again.")
		}
	case updater.RecoveryFailed:
		b.WriteString("Undoing the update failed; the service may be down.")
	default:
		b.WriteString("It was left as found because no automatic step was safe; it needs a human.")
	}
	if reason := notifier.FailureReason(r.Err); reason != "" {
		b.WriteString(" ")
		b.WriteString(reason)
		if !strings.HasSuffix(reason, ".") {
			b.WriteString(".")
		}
	}
	if note := notifier.FailureReason(errors.New(r.Note)); r.Note != "" && note != "" {
		b.WriteString(" Note: ")
		b.WriteString(note)
		if !strings.HasSuffix(note, ".") {
			b.WriteString(".")
		}
	}
	if r.SnapshotID != "" && r.Action != updater.RecoveryCompleted && r.Action != updater.RecoveryRolledBack {
		fmt.Fprintf(&b, " Snapshot %s was kept.", r.SnapshotID)
	}
	return b.String()
}

func shortContainerID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// sameDaemon prefers the updater's own Docker client for listing: recovery
// and self-detection must look at the daemon the updater changes. In
// production both are the same client.
func sameDaemon(u *updater.Updater, fallback updater.ContainerLister) updater.ContainerLister {
	if l := dockerLister(u.Docker); l != nil {
		return l
	}
	return fallback
}

// dockerLister narrows a Docker client to the listing recovery and
// self-detection need; nil when it cannot list.
func dockerLister(c any) updater.ContainerLister {
	if l, ok := c.(updater.ContainerLister); ok {
		return l
	}
	return nil
}

var _ updater.ContainerLister = (*docker.Client)(nil)
