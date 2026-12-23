package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

type fakeResolver struct {
	rec store.PinRecord
	err error
}

func (f fakeResolver) ResolveIndex(_ context.Context, _ string) (store.PinRecord, error) {
	return f.rec, f.err
}

type fakeGate struct{ v verify.Verdict }

func (f fakeGate) Evaluate(_ context.Context, _ verify.Input) verify.Verdict { return f.v }

type fakeRecorder struct {
	set     map[string]store.PinRecord
	existed map[string]store.PinRecord
	getErr  error
	// beforeSetIf runs at the start of SetIf, simulating another writer
	// changing the record between Reconcile's early Get and its write.
	beforeSetIf func(f *fakeRecorder)
}

func (f *fakeRecorder) SetIf(key string, rec store.PinRecord, ok func(existing *store.PinRecord) error) error {
	if f.beforeSetIf != nil {
		f.beforeSetIf(f)
	}
	var cur *store.PinRecord
	if r, found := f.set[key]; found {
		cur = &r
	} else if r, found := f.existed[key]; found {
		cur = &r
	}
	if err := ok(cur); err != nil {
		return err
	}
	return f.Set(key, rec)
}

func (f *fakeRecorder) Get(key string) (store.PinRecord, bool, error) {
	if f.getErr != nil {
		return store.PinRecord{}, false, f.getErr
	}
	if rec, ok := f.set[key]; ok {
		return rec, true, nil
	}
	rec, ok := f.existed[key]
	return rec, ok, nil
}

func (f *fakeRecorder) Set(key string, rec store.PinRecord) error {
	if f.set == nil {
		f.set = map[string]store.PinRecord{}
	}
	f.set[key] = rec
	return nil
}

type fakeAuditor struct{ events []store.AuditEvent }

func (f *fakeAuditor) Audit(e store.AuditEvent) { f.events = append(f.events, e) }

func newReconciler(v verify.Verdict, resErr error) (*Reconciler, *fakeRecorder, *fakeAuditor) {
	rec := &fakeRecorder{}
	aud := &fakeAuditor{}
	r := &Reconciler{
		Resolve: fakeResolver{rec: store.PinRecord{IndexDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", MediaType: "application/vnd.oci.image.index.v1+json", Arches: []string{"amd64", "arm64"}}, err: resErr},
		Gate:    fakeGate{v: v},
		Pins:    rec,
		Audit:   aud,
	}
	return r, rec, aud
}

func upd() Update {
	return Update{Ref: "nginx:1.27", Stack: "web", Service: "nginx", ComposePath: "/stacks/web/compose.yaml", Source: "diun"}
}

func TestReconcile_Allow_QueuesCandidate(t *testing.T) {
	r, rec, aud := newReconciler(verify.Verdict{Decision: verify.DecisionAllow, Reasons: []string{"signature: trusted", "provenance: trusted builder"}}, nil)
	out, err := r.Reconcile(context.Background(), upd())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !out.Queued || out.Held {
		t.Fatalf("outcome = %+v, want queued", out)
	}
	got, ok := rec.set["web/nginx"]
	if !ok {
		t.Fatal("candidate pin was not recorded")
	}
	if got.CanaryState != store.CanaryCandidate {
		t.Fatalf("canary state = %q, want candidate", got.CanaryState)
	}
	if got.IndexDigest != "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || got.Ref != "nginx:1.27" {
		t.Fatalf("pin = %+v, want the resolved index + ref", got)
	}
	if len(aud.events) != 1 || aud.events[0].Action != store.ActionReconcileQueued {
		t.Fatalf("audit = %+v, want one reconcile.queued", aud.events)
	}
}

func TestReconcile_Warn_StillQueues(t *testing.T) {
	r, rec, _ := newReconciler(verify.Verdict{Decision: verify.DecisionWarn, Reasons: []string{"provenance: untrusted"}}, nil)
	out, err := r.Reconcile(context.Background(), upd())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !out.Queued {
		t.Fatalf("warn should still queue for manual promotion; outcome=%+v", out)
	}
	if _, ok := rec.set["web/nginx"]; !ok {
		t.Fatal("warn candidate not recorded")
	}
}

func TestReconcile_Block_HoldsAndDoesNotQueue(t *testing.T) {
	r, rec, aud := newReconciler(verify.Verdict{Decision: verify.DecisionBlock, Reasons: []string{"provenance: untrusted"}}, nil)
	out, err := r.Reconcile(context.Background(), upd())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !out.Held || out.Queued {
		t.Fatalf("outcome = %+v, want held", out)
	}
	if len(rec.set) != 0 {
		t.Fatalf("a blocked update must not be queued, got %+v", rec.set)
	}
	if len(aud.events) != 1 || aud.events[0].Action != store.ActionReconcileHeld {
		t.Fatalf("audit = %+v, want one reconcile.held", aud.events)
	}
}

func TestReconcile_ResolverError_QueuesNothing(t *testing.T) {
	r, rec, _ := newReconciler(verify.Verdict{Decision: verify.DecisionAllow}, errors.New("registry down"))
	if _, err := r.Reconcile(context.Background(), upd()); err == nil {
		t.Fatal("expected an error when the resolver fails")
	}
	if len(rec.set) != 0 {
		t.Fatal("nothing should be queued on a resolver error")
	}
}

func TestReconcile_EmptyIndexDigest_Errors(t *testing.T) {
	r := &Reconciler{Resolve: fakeResolver{rec: store.PinRecord{IndexDigest: ""}}, Gate: fakeGate{v: verify.Verdict{Decision: verify.DecisionAllow}}}
	if _, err := r.Reconcile(context.Background(), upd()); err == nil {
		t.Fatal("expected an error for an empty resolved index digest")
	}
}

func TestReconcile_RequiresStackAndService(t *testing.T) {
	r, _, _ := newReconciler(verify.Verdict{Decision: verify.DecisionAllow}, nil)
	if _, err := r.Reconcile(context.Background(), Update{Ref: "nginx:1.27"}); err == nil {
		t.Fatal("expected an error when stack/service are missing")
	}
}

// TestReconcile_RejectsNonSHA256IndexDigest is the defense-in-depth guard for the
// Recorder path: even if a resolver returns a non-canonical digest, the core must
// refuse to gate or record it as a candidate pin.
func TestReconcile_RejectsNonSHA256IndexDigest(t *testing.T) {
	r := &Reconciler{
		Resolve: fakeResolver{rec: store.PinRecord{IndexDigest: "sha256:abc"}}, // too short
		Gate:    fakeGate{v: verify.Verdict{Decision: verify.DecisionAllow}},
	}
	if _, err := r.Reconcile(context.Background(), Update{Ref: "nginx:1.27", Stack: "s", Service: "web"}); err == nil {
		t.Fatal("Reconcile must refuse a non-sha256 index digest before recording a candidate")
	}
}

func allow() verify.Verdict { return verify.Verdict{Decision: verify.DecisionAllow} }

func reconcileWith(t *testing.T, existing store.PinRecord, u Update) (Outcome, *fakeRecorder, *fakeAuditor) {
	t.Helper()
	r, rec, aud := newReconciler(allow(), nil)
	rec.existed = map[string]store.PinRecord{"web/nginx": existing}
	out, err := r.Reconcile(context.Background(), u)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return out, rec, aud
}

func wantHeldKept(t *testing.T, out Outcome, rec *fakeRecorder, aud *fakeAuditor) {
	t.Helper()
	if !out.Held || out.Queued {
		t.Fatalf("outcome = %+v, want held and not queued", out)
	}
	if _, wrote := rec.set["web/nginx"]; wrote {
		t.Fatal("the existing record must not be overwritten")
	}
	if len(aud.events) != 1 || aud.events[0].Action != store.ActionReconcileHeld {
		t.Fatalf("want one reconcile.held audit entry, got %+v", aud.events)
	}
}

// Review H3a: a new-tag update never replaces a captured, promoted or canary pin.
func TestReconcile_NewTagKeepsExistingPin(t *testing.T) {
	for _, old := range []store.PinRecord{
		{CanaryState: ""},
		{CanaryState: store.CanaryPromoted},
		{CanaryState: store.CanaryActive},
		// A captured pin (written into compose by capture --apply) is recorded
		// as "candidate" but is NOT a proposal.
		{CanaryState: store.CanaryCandidate},
		{CanaryState: store.CanaryCandidate, Proposed: false, BackupPath: "/b"},
	} {
		old.IndexDigest = "sha256:old"
		u := upd()
		u.NewTag = true
		out, rec, aud := reconcileWith(t, old, u)
		wantHeldKept(t, out, rec, aud)
		if !strings.Contains(aud.events[0].Detail, "existing pin kept") {
			t.Fatalf("audit detail %q", aud.events[0].Detail)
		}
	}
}

func TestReconcile_NewTagMayReplaceCandidateOrCreate(t *testing.T) {
	u := upd()
	u.NewTag = true
	out, rec, _ := reconcileWith(t, store.PinRecord{IndexDigest: "sha256:old", CanaryState: store.CanaryCandidate, Proposed: true}, u)
	if !out.Queued || rec.set["web/nginx"].CanaryState != store.CanaryCandidate || !rec.set["web/nginx"].Proposed {
		t.Fatalf("a candidate may be replaced, got %+v", out)
	}
	r, rec2, _ := newReconciler(allow(), nil)
	if out, err := r.Reconcile(context.Background(), u); err != nil || !out.Queued || len(rec2.set) != 1 {
		t.Fatalf("no record: must create one, got %+v err=%v", out, err)
	}
}

// Review H3b: an active canary is never overwritten, new tag or not; a
// replaced record keeps its rollback paths.
func TestReconcile_NeverOverwritesActiveCanary(t *testing.T) {
	out, rec, aud := reconcileWith(t, store.PinRecord{IndexDigest: "sha256:old", CanaryState: store.CanaryActive, BackupPath: "/b"}, upd())
	wantHeldKept(t, out, rec, aud)
}

func TestReconcile_ReplacementCarriesComposePathButNotBackupPath(t *testing.T) {
	u := upd()
	u.ComposePath = ""
	out, rec, _ := reconcileWith(t, store.PinRecord{IndexDigest: "sha256:old", ComposePath: "/stacks/web/compose.yaml", BackupPath: "/stacks/web/compose.yaml.bak"}, u)
	got := rec.set["web/nginx"]
	if !out.Queued || got.ComposePath != "/stacks/web/compose.yaml" || got.BackupPath != "" {
		t.Fatalf("ComposePath carries over but BackupPath must not (a proposal was never written to compose), got %+v", got)
	}
}

func TestReconcile_UnreadablePinStateFailsClosed(t *testing.T) {
	r, rec, _ := newReconciler(allow(), nil)
	rec.getErr = errors.New("boom")
	if out, err := r.Reconcile(context.Background(), upd()); err == nil || out.Queued || len(rec.set) != 0 {
		t.Fatalf("unreadable pin state must fail closed, got %+v err=%v", out, err)
	}
}

// A record that changes between the early Get and the write (slow gate) is
// re-checked by SetIf: an active canary appearing meanwhile holds the update.
func TestReconcile_HoldRecheckedAtWriteTime(t *testing.T) {
	r, rec, aud := newReconciler(allow(), nil)
	rec.beforeSetIf = func(f *fakeRecorder) {
		f.existed = map[string]store.PinRecord{"web/nginx": {IndexDigest: "sha256:old", CanaryState: store.CanaryActive, BackupPath: "/b"}}
	}
	out, err := r.Reconcile(context.Background(), upd())
	if err != nil {
		t.Fatalf("a write-time refusal is a hold, not an error: %v", err)
	}
	wantHeldKept(t, out, rec, aud)
}

func TestReconcile_ProposalIsMarkedProposed(t *testing.T) {
	r, rec, _ := newReconciler(allow(), nil)
	if _, err := r.Reconcile(context.Background(), upd()); err != nil {
		t.Fatal(err)
	}
	if !rec.set["web/nginx"].Proposed {
		t.Fatal("reconcile must mark its record Proposed")
	}
}

// A captured pin (capture --apply wrote it into compose; candidate, not a
// proposal) keeps its rollback data: even a same-tag proposal must not
// replace it.
func TestReconcile_SameTagKeepsCapturedCandidateWithBackup(t *testing.T) {
	existing := store.PinRecord{IndexDigest: "sha256:old", CanaryState: store.CanaryCandidate, ComposePath: "/stacks/web/compose.yaml", BackupPath: "/stacks/web/compose.yaml.bak"}
	out, rec, _ := reconcileWith(t, existing, upd())
	if out.Queued || !out.Held {
		t.Fatalf("captured candidate with rollback data must be held, got %+v", out)
	}
	if _, wrote := rec.set["web/nginx"]; wrote {
		t.Fatal("captured candidate must not be overwritten")
	}
}
