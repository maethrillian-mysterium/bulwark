package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func failureTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func openFailureStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestFilterByDedup_RollbackAfterAvailableSameDigestIsDelivered(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	avail := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:new", Risk: types.RiskSafe, Action: types.ActionNeedsReview}
	markSentEvents(st, []notifier.Event{avail}, []notifier.DispatchResult{{Notifier: "n", Sent: 1}}, now, failureTestLogger())

	// Sanity: the same "available" event is still deduped.
	kept, silenced := filterByDedup(st, []notifier.Event{avail}, false, now.Add(time.Hour), 24*time.Hour, failureTestLogger())
	if len(kept) != 0 || silenced != 1 {
		t.Fatalf("available event: kept=%d silenced=%d, want 0/1", len(kept), silenced)
	}

	rb := avail
	rb.Action = types.ActionRolledBack
	kept, silenced = filterByDedup(st, []notifier.Event{rb}, false, now.Add(time.Hour), 24*time.Hour, failureTestLogger())
	if len(kept) != 1 || silenced != 0 {
		t.Fatalf("rollback: kept=%d silenced=%d, want 1/0", len(kept), silenced)
	}
}

func TestFilterByDedup_RepeatedFailuresEachNotify(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	rb := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:new", Risk: types.RiskSafe, Action: types.ActionRolledBack}
	for i := 0; i < 3; i++ {
		kept, _ := filterByDedup(st, []notifier.Event{rb}, false, now.Add(time.Duration(i)*time.Minute), 24*time.Hour, failureTestLogger())
		if len(kept) != 1 {
			t.Fatalf("cycle %d: failure was silenced", i)
		}
		markSentEvents(st, kept, []notifier.DispatchResult{{Notifier: "n", Sent: 1}}, now, failureTestLogger())
	}
}

func TestFilterByApproval_RollbackOfApprovedUpdateIsDelivered(t *testing.T) {
	st := openFailureStore(t)
	if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "web", RegistryDigest: "sha256:new"}, Decision: store.DecisionApproved}); err != nil {
		t.Fatal(err)
	}
	avail := notifier.Event{Container: "web", RegistryDigest: "sha256:new", Risk: types.RiskReview, Action: types.ActionNeedsReview}
	rb := avail
	rb.Action = types.ActionRolledBack
	failed := avail
	failed.Action = types.ActionFailed

	kept, decided := filterByApproval(st, []notifier.Event{avail, rb, failed}, nil, nil, failureTestLogger())
	if decided != 1 || len(kept) != 2 {
		t.Fatalf("kept=%d decided=%d, want 2/1 (only the non-failure event silenced)", len(kept), decided)
	}
	for _, e := range kept {
		if !e.IsFailure() {
			t.Errorf("non-failure event kept: %+v", e)
		}
	}
}

func TestAdjustEventActions_FailedApplyNotRolledBack(t *testing.T) {
	events := []notifier.Event{
		{Container: "failed", Risk: types.RiskSafe, Action: types.ActionNeedsReview, Rationale: "patch bump"},
		{Container: "rolled", Risk: types.RiskSafe, Action: types.ActionNeedsReview},
		{Container: "ok", Risk: types.RiskSafe, Action: types.ActionNeedsReview},
		{Container: "gate", Risk: types.RiskSafe, Action: types.ActionNeedsReview},
	}
	adjustEventActions(events, map[string]applyOutcome{
		"failed": {Err: errors.New("stop old: Client.Timeout exceeded; token=abc123")},
		"rolled": {RolledBack: true, Err: errors.New("health check failed: status=exited")},
		"ok":     {Success: true},
		"gate":   {Blocked: true},
	})
	if events[0].Action != types.ActionFailed {
		t.Errorf("failed apply action = %v, want failed", events[0].Action)
	}
	if !strings.Contains(events[0].Rationale, "Client.Timeout") || strings.Contains(events[0].Rationale, "abc123") {
		t.Errorf("failed rationale should carry a scrubbed reason: %q", events[0].Rationale)
	}
	if !strings.Contains(events[0].Rationale, "Update did not complete:") || !strings.Contains(events[0].Rationale, "Check the container's state.") || strings.Contains(events[0].Rationale, "NOT rolled back") {
		t.Errorf("failed rationale wording: %q", events[0].Rationale)
	}
	if !strings.Contains(events[0].Rationale, "patch bump") {
		t.Errorf("original rationale lost: %q", events[0].Rationale)
	}
	if events[1].Action != types.ActionRolledBack || !strings.Contains(events[1].Rationale, "health check failed") {
		t.Errorf("rolled back: %v %q", events[1].Action, events[1].Rationale)
	}
	if events[2].Action != types.ActionAutoUpdated {
		t.Errorf("success action = %v", events[2].Action)
	}
	if events[3].Action != types.ActionBlocked || events[3].Rationale == "" {
		t.Errorf("gate block: %v %q", events[3].Action, events[3].Rationale)
	}
}

// End to end over the real dispatcher: a failed SAFE apply reaches a
// review-level channel, while a routine SAFE success does not.
func TestFailedSafeApplyReachesReviewChannel_RoutineSuccessDoesNot(t *testing.T) {
	rec := &recordingNotifier{name: "review-chan", min: types.RiskReview}
	d := notifier.NewDispatcher([]notifier.Notifier{rec}, nil, 0)
	events := []notifier.Event{
		{Container: "failed", Risk: types.RiskSafe, Action: types.ActionNeedsReview},
		{Container: "ok", Risk: types.RiskSafe, Action: types.ActionNeedsReview},
	}
	adjustEventActions(events, map[string]applyOutcome{
		"failed": {Err: errors.New("create new: boom")},
		"ok":     {Success: true},
	})
	res := d.Dispatch(context.Background(), events)
	if res[0].Sent != 1 || res[0].Skipped != 1 {
		t.Fatalf("sent=%d skipped=%d, want 1/1", res[0].Sent, res[0].Skipped)
	}
}

// Failures are never deferred into the digest buffer.
func TestSplitForDigest_FailuresNeverBuffered(t *testing.T) {
	events := []notifier.Event{
		{Container: "failed", Risk: types.RiskSafe, Action: types.ActionFailed},
		{Container: "gate", Risk: types.RiskSafe, Action: types.ActionBlocked},
		{Container: "ok", Risk: types.RiskSafe, Action: types.ActionAutoUpdated},
	}
	urgent, buffered := notifier.SplitForDigest(events)
	if len(urgent) != 2 || len(buffered) != 1 || buffered[0].Container != "ok" {
		t.Fatalf("urgent=%d buffered=%d", len(urgent), len(buffered))
	}
}

func TestFilterByDedup_TrustGateBlock(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	ttl := 24 * time.Hour
	sent := []notifier.DispatchResult{{Notifier: "n", Sent: 1}}
	avail := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:new", Risk: types.RiskSafe, Action: types.ActionNeedsReview}
	markSentEvents(st, []notifier.Event{avail}, sent, now, failureTestLogger())

	blk := avail
	blk.Action = types.ActionBlocked
	kept, _ := filterByDedup(st, []notifier.Event{blk}, false, now.Add(time.Hour), ttl, failureTestLogger())
	if len(kept) != 1 {
		t.Fatal("first block after an available record must be delivered")
	}
	markSentEvents(st, kept, sent, now.Add(time.Hour), failureTestLogger())
	kept, silenced := filterByDedup(st, []notifier.Event{blk}, false, now.Add(2*time.Hour), ttl, failureTestLogger())
	if len(kept) != 0 || silenced != 1 {
		t.Fatalf("repeat block within TTL: kept=%d silenced=%d", len(kept), silenced)
	}
	kept, _ = filterByDedup(st, []notifier.Event{blk}, false, now.Add(26*time.Hour), ttl, failureTestLogger())
	if len(kept) != 1 {
		t.Fatal("block must repeat after the TTL")
	}
	// The block record must not silence the rollback of the same digest.
	rb := avail
	rb.Action = types.ActionRolledBack
	kept, _ = filterByDedup(st, []notifier.Event{rb}, false, now.Add(2*time.Hour), ttl, failureTestLogger())
	if len(kept) != 1 {
		t.Fatal("rollback must never be suppressed")
	}
}

// A hold other than the trust gate (U10f's snapshot hold) must say why and
// how to unblock, not claim the trust gate held it, and must still be an
// alarm that reaches every channel.
func TestAdjustEventActions_SnapshotHoldHasOwnReason(t *testing.T) {
	events := []notifier.Event{{Container: "db", Risk: types.RiskSafe, Action: types.ActionNeedsReview}}
	adjustEventActions(events, map[string]applyOutcome{
		"db": {Blocked: true, HoldReason: "snapshot hold: no snapshot backend is active; set bulwark.snapshot.dataset"},
	})
	e := events[0]
	if e.Action != types.ActionBlocked || !e.IsFailure() {
		t.Fatalf("snapshot hold must be a failure-class block: action=%v", e.Action)
	}
	if strings.Contains(e.Rationale, "trust gate") || !strings.Contains(e.Rationale, "no snapshot backend is active") || !strings.Contains(e.Rationale, "NOT applied") {
		t.Errorf("snapshot hold rationale: %q", e.Rationale)
	}
}

// The usual path of a human-approved update: "needs review" was notified for
// this digest, then the operator approves it and it is applied. The outcome is
// news, not a repeat. A dry run changes nothing and says the same thing every
// cycle, so it stays deduped, and it must not silence the real apply after it.
func TestFilterByDedup_AppliedAfterReviewSameDigestIsDelivered(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	ttl := 24 * time.Hour
	sent := []notifier.DispatchResult{{Notifier: "n", Sent: 1}}
	review := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:new", Risk: types.RiskReview, Action: types.ActionNeedsReview}
	markSentEvents(st, []notifier.Event{review}, sent, now, failureTestLogger())

	applied := review
	applied.Action = types.ActionAutoUpdated
	kept, silenced := filterByDedup(st, []notifier.Event{applied}, true, now.Add(time.Hour), ttl, failureTestLogger())
	if len(kept) != 0 || silenced != 1 {
		t.Fatalf("dry run: kept=%d silenced=%d, want 0/1", len(kept), silenced)
	}
	kept, silenced = filterByDedup(st, []notifier.Event{applied}, false, now.Add(time.Hour), ttl, failureTestLogger())
	if len(kept) != 1 || silenced != 0 {
		t.Fatalf("applied: kept=%d silenced=%d, want 1/0", len(kept), silenced)
	}
}
