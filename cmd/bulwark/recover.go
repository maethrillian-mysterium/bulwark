package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/ranklancer/bulwark/internal/api"
	"github.com/ranklancer/bulwark/internal/docker"
	"github.com/ranklancer/bulwark/internal/notifier"
	"github.com/ranklancer/bulwark/internal/store"
	"github.com/ranklancer/bulwark/internal/updater"
	"github.com/ranklancer/bulwark/pkg/types"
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
// failure to run recovery at all is logged; the daemon still starts, and
// later updates of an affected container fail on the name clash rather than
// guess.
func runStartupRecovery(ctx context.Context, u *updater.Updater, lister updater.ContainerLister, st *store.Store, bus *api.EventBus, dispatch func(context.Context, []notifier.Event) []notifier.DispatchResult, metrics *api.Metrics, logger *slog.Logger) []updater.Recovery {
	if u == nil {
		return nil
	}
	if lister = sameDaemon(u, lister); lister == nil {
		return nil
	}
	recs, err := u.Recover(ctx, lister)
	if err != nil {
		logger.Error("startup recovery could not run; check for containers named *"+updater.PreservedSuffix+" by hand", "err", err)
		return nil
	}
	if len(recs) == 0 {
		return nil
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
	return recs
}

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
