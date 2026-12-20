package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// While startup recovery has not succeeded no update is applied, but the
// scan still runs.
func TestRunScanCycle_RecoveryNotReady_HoldsApplyKeepsScan(t *testing.T) {
	pulled, results := runTwoUpdatesReady(t, nil, func(context.Context) bool { return false })
	if len(pulled) != 0 {
		t.Fatalf("applied %v with recovery not ready", pulled)
	}
	if len(results) != 2 {
		t.Fatalf("scan must still run, results = %d", len(results))
	}
	if pulled, _ := runTwoUpdatesReady(t, nil, func(context.Context) bool { return true }); len(pulled) != 2 {
		t.Fatalf("ready recovery must not hold apply, pulled %v", pulled)
	}
}

// A recovery that cannot run (here: the daemon cannot list containers) is
// audited and notified, apply stays held, and a later attempt that works
// releases it.
func TestRecoveryGate_FailsClosedReportsAndRetries(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	var failing atomic.Bool
	failing.Store(true)
	stub := &listFailStub{stubUpdaterDocker: u10eStub(docker.HealthHealthy), fail: &failing}
	upd := u10eUpdater(stub)
	var sent []notifier.Event
	dispatch := func(_ context.Context, evs []notifier.Event) []notifier.DispatchResult {
		sent = append(sent, evs...)
		return nil
	}
	g := newStartupRecoveryGate(upd, nil, st, nil, dispatch, nil, quietLogger())

	if g.Ready(context.Background()) {
		t.Fatal("recovery failed but the gate reports ready")
	}
	if g.Ready(context.Background()) {
		t.Fatal("still failing but ready")
	}
	events, _ := st.ReadAudit(0)
	if len(events) != 1 || events[0].Action != store.ActionAppliedFailed {
		t.Fatalf("want exactly one audit event for repeated failures, got %+v", events)
	}
	if len(sent) != 1 || sent[0].Action != types.ActionFailed {
		t.Fatalf("want exactly one failure notification, got %+v", sent)
	}
	// Past the report interval it is reported again.
	g.now = func() time.Time { return time.Now().Add(2 * recoveryReportEvery) }
	g.Ready(context.Background())
	if len(sent) != 2 {
		t.Fatalf("hourly re-report missing, sent %d", len(sent))
	}

	failing.Store(false)
	if !g.Ready(context.Background()) {
		t.Fatal("recovery succeeded but the gate is still closed")
	}
}

// A nil gate (no recovery configured: dry run, no data dir) never holds.
func TestRecoveryGate_NilIsReady(t *testing.T) {
	var g *recoveryGate
	if !g.Ready(context.Background()) {
		t.Fatal("nil gate must be ready")
	}
}

// listFailStub fails ListContainers (what recovery needs first) while fail is set.
type listFailStub struct {
	*stubUpdaterDocker
	fail *atomic.Bool
}

func (l *listFailStub) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	if l.fail.Load() {
		return nil, errors.New("daemon not ready")
	}
	return l.stubUpdaterDocker.ListContainers(ctx, all)
}
