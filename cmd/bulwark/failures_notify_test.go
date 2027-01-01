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
	markSentEvents(st, []notifier.Event{avail}, []notifier.DispatchResult{{Notifier: "n", Sent: 1, Delivered: []int{0}}}, now, failureTestLogger(), nil)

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
		markSentEvents(st, kept, []notifier.DispatchResult{{Notifier: "n", Sent: 1, Delivered: []int{0}}}, now, failureTestLogger(), nil)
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
	sent := []notifier.DispatchResult{{Notifier: "n", Sent: 1, Delivered: []int{0}}}
	avail := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:new", Risk: types.RiskSafe, Action: types.ActionNeedsReview}
	markSentEvents(st, []notifier.Event{avail}, sent, now, failureTestLogger(), nil)

	blk := avail
	blk.Action = types.ActionBlocked
	kept, _ := filterByDedup(st, []notifier.Event{blk}, false, now.Add(time.Hour), ttl, failureTestLogger())
	if len(kept) != 1 {
		t.Fatal("first block after an available record must be delivered")
	}
	markSentEvents(st, kept, sent, now.Add(time.Hour), failureTestLogger(), nil)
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
	sent := []notifier.DispatchResult{{Notifier: "n", Sent: 1, Delivered: []int{0}}}
	review := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:new", Risk: types.RiskReview, Action: types.ActionNeedsReview}
	markSentEvents(st, []notifier.Event{review}, sent, now, failureTestLogger(), nil)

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

// An alert that one channel missed is recorded as missing there and retried on
// that channel alone until it arrives. One that no channel delivered is not
// recorded at all.
func TestDedup_RetriesOnlyTheChannelThatMissedTheAlert(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	ttl := 24 * time.Hour
	log := failureTestLogger()
	events := []notifier.Event{
		{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:a", Risk: types.RiskReview, Action: types.ActionNeedsReview},
		{Container: "db", ContainerID: "c2", RegistryDigest: "sha256:b", Risk: types.RiskReview, Action: types.ActionNeedsReview},
		{Container: "lost", ContainerID: "c3", RegistryDigest: "sha256:c", Risk: types.RiskReview, Action: types.ActionNeedsReview},
	}
	markSentEvents(st, events, []notifier.DispatchResult{
		{Notifier: "push", Delivered: []int{0, 1}, Undelivered: []int{2}},
		{Notifier: "email", Delivered: []int{0}, Undelivered: []int{1, 2}},
	}, now, log, nil)

	for i := 1; i <= 2; i++ { // the retry fails once, too
		kept, silenced := filterByDedup(st, events, false, now.Add(time.Duration(i)*time.Hour), ttl, log)
		if len(kept) != 2 || silenced != 1 {
			t.Fatalf("scan %d: kept=%d silenced=%d, want 2/1", i, len(kept), silenced)
		}
		if kept[0].Container != "db" || len(kept[0].OnlyChannels) != 1 || kept[0].OnlyChannels[0] != "email" {
			t.Errorf("scan %d: db must be retried by email only: %+v", i, kept[0])
		}
		if kept[1].Container != "lost" || len(kept[1].OnlyChannels) != 0 {
			t.Errorf("scan %d: lost must go to every channel: %+v", i, kept[1])
		}
		markSentEvents(st, kept, []notifier.DispatchResult{{Notifier: "push", Undelivered: []int{1}}, {Notifier: "email", Undelivered: []int{0, 1}}}, now.Add(time.Duration(i)*time.Hour), log, nil)
	}

	at := now.Add(3 * time.Hour)
	kept, _ := filterByDedup(st, events, false, at, ttl, log)
	markSentEvents(st, kept, []notifier.DispatchResult{{Notifier: "push", Delivered: []int{1}}, {Notifier: "email", Delivered: []int{0, 1}}}, at, log, nil)
	if kept, _ := filterByDedup(st, events, false, at.Add(time.Hour), ttl, log); len(kept) != 0 {
		t.Fatalf("everything arrived, yet %d events are sent again", len(kept))
	}
	// The retry did not delay the daily reminder of the channel that was fine.
	kept, _ = filterByDedup(st, events, false, now.Add(ttl+time.Minute), ttl, log)
	if len(kept) != 2 || len(kept[1].OnlyChannels) != 0 {
		t.Fatalf("reminder: %+v", kept)
	}
}

// An interrupted update is left unrecorded, and the events after it keep their
// own delivery result.
func TestMarkSentEvents_SkipKeepsIndexesAligned(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	events := []notifier.Event{
		{Container: "cut", ContainerID: "c1", RegistryDigest: "sha256:a", Risk: types.RiskReview, Action: types.ActionNeedsReview},
		{Container: "lost", ContainerID: "c2", RegistryDigest: "sha256:b", Risk: types.RiskReview, Action: types.ActionNeedsReview},
		{Container: "ok", ContainerID: "c3", RegistryDigest: "sha256:c", Risk: types.RiskReview, Action: types.ActionNeedsReview},
	}
	markSentEvents(st, events, []notifier.DispatchResult{{Notifier: "n", Delivered: []int{0, 2}, Undelivered: []int{1}}},
		now, failureTestLogger(), interrupted(map[string]applyOutcome{"cut": {Interrupted: true}}))
	kept, _ := filterByDedup(st, events, false, now.Add(time.Hour), 24*time.Hour, failureTestLogger())
	if len(kept) != 2 || kept[0].Container != "cut" || kept[1].Container != "lost" {
		t.Fatalf("kept %+v, want cut and lost", kept)
	}
}

// The DIUN webhook records under the container name. A channel it missed is
// retried by the scan, which records under the container ID, and the record is
// cleared once the retry arrives. A later reminder may miss a channel again.
func TestDedup_RetryFindsTheWebhooksRecord(t *testing.T) {
	st := openFailureStore(t)
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	ttl, log := 24*time.Hour, failureTestLogger()
	e := notifier.Event{Container: "web", ContainerID: "c1", RegistryDigest: "sha256:a", Risk: types.RiskReview, Action: types.ActionNeedsReview}
	key := store.NotificationKey{ContainerID: "web", RegistryDigest: "sha256:a"}
	if err := st.MarkNotified(key, store.NotificationRecord{ContainerName: "web", Level: e.Risk}, now.Add(-2*ttl)); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkNotified(key, store.NotificationRecord{ContainerName: "web", Level: e.Risk, Undelivered: []string{"email"}}, now); err != nil {
		t.Fatal(err)
	}
	at := now.Add(time.Hour)
	kept, _ := filterByDedup(st, []notifier.Event{e}, false, at, ttl, log)
	if len(kept) != 1 || len(kept[0].OnlyChannels) != 1 {
		t.Fatalf("kept %+v, want a retry by email", kept)
	}
	markSentEvents(st, kept, []notifier.DispatchResult{{Notifier: "email", Delivered: []int{0}}}, at, log, nil)
	if kept, _ := filterByDedup(st, []notifier.Event{e}, false, at, ttl, log); len(kept) != 0 {
		t.Fatalf("the retry arrived, yet it is sent again: %+v", kept)
	}
}
