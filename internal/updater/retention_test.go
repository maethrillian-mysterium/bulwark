package updater

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

type failingDestroyBackend struct {
	fakeSnapshotBackend
	err error
}

func (f *failingDestroyBackend) Destroy(_ context.Context, id string) error {
	f.destroyed = append(f.destroyed, id)
	return f.err
}

type otherNameBackend struct{ fakeSnapshotBackend }

func (o *otherNameBackend) Name() string { return "other" }

func applyWithSnapshot(t *testing.T, u *Updater) Result {
	t.Helper()
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"old-id": sampleInspect("old-id", "sonarr", "lscr.io/.../sonarr:1.0"),
	}}
	u.Docker = fd
	u.StartupGrace, u.StabilityWindow = time.Millisecond, time.Millisecond
	u.HealthInterval, u.HealthTimeout = time.Millisecond, 100*time.Millisecond
	res := u.ApplyWithOptions(context.Background(), "old-id", "lscr.io/.../sonarr:1.1",
		ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Err != nil {
		t.Fatalf("Apply: %v", res.Err)
	}
	return res
}

func TestRetention_SuccessKeepsSnapshotAndRecordsIt(t *testing.T) {
	dir := t.TempDir()
	snap := &fakeSnapshotBackend{}
	store := NewRetentionStore(dir)
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	base := time.Now() // the health wait polls Now, so it must advance
	u := &Updater{Snapshots: snap, Retention: store, SnapshotRetention: time.Hour, Now: func() time.Time { return t0.Add(time.Since(base)) }}
	res := applyWithSnapshot(t, u)
	if len(snap.destroyed) != 0 {
		t.Fatalf("snapshot destroyed on success despite retention: %v", snap.destroyed)
	}
	if !res.SnapshotRetained || res.SnapshotID == "" {
		t.Errorf("SnapshotRetained=%v id=%q", res.SnapshotRetained, res.SnapshotID)
	}
	recs, err := store.List()
	if err != nil || len(recs) != 1 {
		t.Fatalf("records = %v, err %v", recs, err)
	}
	if r := recs[0]; r.Container != "sonarr" || r.SnapshotID != res.SnapshotID || r.Backend != "fake" || r.RetainedAt.Before(t0) || r.RetainedAt.Sub(t0) > time.Minute {
		t.Errorf("record = %+v", r)
	}
}

func TestRetention_NilStoreDestroysImmediately(t *testing.T) {
	snap := &fakeSnapshotBackend{}
	u := &Updater{Snapshots: snap}
	res := applyWithSnapshot(t, u)
	if len(snap.destroyed) != 1 || res.SnapshotRetained {
		t.Errorf("destroyed=%v retained=%v, want immediate destroy", snap.destroyed, res.SnapshotRetained)
	}
}

type brokenStore struct{}

func (brokenStore) Put(RetainedSnapshot) error          { return errors.New("disk full") }
func (brokenStore) List() ([]RetainedSnapshot, error)   { return nil, nil }
func (brokenStore) Remove(string, string, string) error { return nil }

func TestRetention_RecordFailureDestroysNow(t *testing.T) {
	snap := &fakeSnapshotBackend{}
	u := &Updater{Snapshots: snap, Retention: brokenStore{}}
	res := applyWithSnapshot(t, u)
	if len(snap.destroyed) != 1 || res.SnapshotRetained {
		t.Errorf("destroyed=%v retained=%v: an unrecorded snapshot must not leak", snap.destroyed, res.SnapshotRetained)
	}
}

func TestPrune(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	rec := RetainedSnapshot{Container: "sonarr", SnapshotID: "snap-1", Backend: "fake", RetainedAt: t0}
	cases := []struct {
		name      string
		now       time.Time
		cycle     time.Time
		retention time.Duration
		skip      map[string]bool
		backend   func() (*fakeSnapshotBackend, func() []string, func(*Updater))
		wantGone  bool
		wantCalls int
	}{
		{name: "released", now: t0.Add(2 * time.Hour), cycle: t0.Add(time.Minute), retention: time.Hour, wantGone: true, wantCalls: 1},
		{name: "retention not elapsed", now: t0.Add(30 * time.Minute), cycle: t0.Add(time.Minute), retention: time.Hour},
		{name: "same cycle", now: t0.Add(2 * time.Hour), cycle: t0, retention: 0},
		{name: "zero retention next cycle", now: t0.Add(time.Minute), cycle: t0.Add(time.Second), retention: 0, wantGone: true, wantCalls: 1},
		{name: "container rolled back this cycle", now: t0.Add(2 * time.Hour), cycle: t0.Add(time.Minute), retention: time.Hour, skip: map[string]bool{"sonarr": true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := &fakeSnapshotBackend{}
			store := NewRetentionStore(t.TempDir())
			if err := store.Put(rec); err != nil {
				t.Fatal(err)
			}
			u := &Updater{Snapshots: snap, Retention: store, SnapshotRetention: tc.retention, Now: func() time.Time { return tc.now }}
			if err := u.PruneRetainedSnapshotsSkipping(context.Background(), tc.cycle, tc.skip); err != nil {
				t.Fatal(err)
			}
			recs, _ := store.List()
			if gone := len(recs) == 0; gone != tc.wantGone {
				t.Errorf("record gone=%v, want %v", gone, tc.wantGone)
			}
			if len(snap.destroyed) != tc.wantCalls {
				t.Errorf("destroy calls = %v, want %d", snap.destroyed, tc.wantCalls)
			}
		})
	}
}

func TestPrune_PlainEntryPoint(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	snap := &fakeSnapshotBackend{}
	store := NewRetentionStore(t.TempDir())
	_ = store.Put(RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", RetainedAt: t0})
	u := &Updater{Snapshots: snap, Retention: store, Now: func() time.Time { return t0.Add(time.Hour) }}
	if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute)); err != nil || len(snap.destroyed) != 1 {
		t.Fatalf("err=%v destroyed=%v", err, snap.destroyed)
	}
}

func TestPrune_DestroyErrorKeepsRecord(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	be := &failingDestroyBackend{err: errors.New("busy")}
	store := NewRetentionStore(t.TempDir())
	_ = store.Put(RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", RetainedAt: t0})
	u := &Updater{Snapshots: be, Retention: store, Now: func() time.Time { return t0.Add(time.Hour) }}
	err := u.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute))
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("err = %v", err)
	}
	if recs, _ := store.List(); len(recs) != 1 {
		t.Errorf("record dropped after a failed destroy: %v", recs)
	}
	// Retry next cycle succeeds.
	be.err = nil
	if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if recs, _ := store.List(); len(recs) != 0 {
		t.Errorf("record kept after a successful retry: %v", recs)
	}
}

func TestPrune_BackendMismatchOrMissingKeepsRecord(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	for name, be := range map[string]*Updater{
		"different backend": {Snapshots: &otherNameBackend{}},
		"no backend":        {},
	} {
		store := NewRetentionStore(t.TempDir())
		_ = store.Put(RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", RetainedAt: t0})
		be.Retention = store
		be.Now = func() time.Time { return t0.Add(time.Hour) }
		if err := be.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if recs, _ := store.List(); len(recs) != 1 {
			t.Errorf("%s: record dropped: %v", name, recs)
		}
	}
	if err := (&Updater{}).PruneRetainedSnapshots(context.Background(), t0); err != nil {
		t.Errorf("nil store: %v", err)
	}
}

func TestStore_ConcurrentPutKeepsBoth(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	const n = 20
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := NewRetentionStore(dir) // independent opens, as two processes would
			id := string(rune('a' + i))
			if err := s.Put(RetainedSnapshot{Container: "c", SnapshotID: id, Backend: "fake", RetainedAt: time.Unix(int64(i), 0)}); err != nil {
				t.Errorf("put %s: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
	recs, err := NewRetentionStore(dir).List()
	if err != nil || len(recs) != n {
		t.Fatalf("got %d records, err %v; want %d", len(recs), err, n)
	}
}

func TestStore_PutDuplicateKeepsOriginalAndValidates(t *testing.T) {
	s := NewRetentionStore(t.TempDir())
	if err := s.Put(RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", RetainedAt: time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
	err := s.Put(RetainedSnapshot{Container: "b", SnapshotID: "s", Backend: "fake", RetainedAt: time.Unix(2, 0)})
	if !errors.Is(err, ErrDuplicateSnapshotID) {
		t.Fatalf("err = %v, want ErrDuplicateSnapshotID", err)
	}
	if recs, _ := s.List(); len(recs) != 1 || recs[0].RetainedAt.Unix() != 1 || recs[0].Container != "a" {
		t.Errorf("original record not kept: %v", recs)
	}
	// A different identity is a different snapshot.
	if err := s.Put(RetainedSnapshot{Container: "c", SnapshotID: "s", Backend: "fake", Identity: "other", RetainedAt: time.Unix(3, 0)}); err != nil {
		t.Errorf("different identity rejected: %v", err)
	}
	if err := s.Put(RetainedSnapshot{Backend: "fake"}); err == nil {
		t.Error("record without an id accepted")
	}
	if err := s.Remove("fake", "", "absent"); err != nil {
		t.Errorf("removing an absent record: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(filepath.Dir(s.path), retentionFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode: %v %v", fi, err)
	}
}

func TestStore_CorruptFileIsAnErrorNotAReset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, retentionFile)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewRetentionStore(dir)
	if _, err := s.List(); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("List err = %v", err)
	}
	if err := s.Put(RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake"}); err == nil {
		t.Error("Put over a corrupt file succeeded")
	}
	if b, _ := os.ReadFile(path); string(b) != "{not json" {
		t.Errorf("corrupt file was overwritten: %q", b)
	}
	// Wrong schema version is refused too.
	_ = os.WriteFile(path, []byte(`{"version":99,"snapshots":[]}`), 0o600)
	if _, err := s.List(); err == nil {
		t.Error("unsupported version accepted")
	}
}

func TestRetainSnapshot_DuplicateDoesNotDestroy(t *testing.T) {
	store := NewRetentionStore(t.TempDir())
	snap := &fakeSnapshotBackend{}
	u := &Updater{Snapshots: snap, Retention: store, SnapshotRetention: time.Hour}
	if err := store.Put(RetainedSnapshot{Container: "sonarr", SnapshotID: "snap-dup", Backend: snap.Name(), RetainedAt: time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	res := &Result{SnapshotID: "snap-dup"}
	u.retainSnapshot(context.Background(), res, "sonarr", "tank/data/sonarr", "", slog.New(slog.NewTextHandler(&logs, nil)))
	if len(snap.destroyed) != 0 {
		t.Fatalf("duplicate id destroyed the earlier retained snapshot: %v", snap.destroyed)
	}
	if res.SnapshotRetained {
		t.Error("duplicate must not be marked retained")
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "snapshot id reused") {
		t.Errorf("want ERROR about reuse, got %q", logs.String())
	}
	if recs, _ := store.List(); len(recs) != 1 || recs[0].RetainedAt.Unix() != 1 {
		t.Errorf("original record changed: %v", recs)
	}
}

func TestPrune_StopsOnCancelledContext(t *testing.T) {
	store := NewRetentionStore(t.TempDir())
	be := &fakeSnapshotBackend{}
	for _, id := range []string{"a1", "a2"} {
		_ = store.Put(RetainedSnapshot{Container: id, SnapshotID: id, Backend: be.Name(), RetainedAt: time.Unix(1, 0)})
	}
	var logs bytes.Buffer
	u := &Updater{Snapshots: be, Retention: store, SnapshotRetention: time.Hour, Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := u.PruneRetainedSnapshots(ctx, time.Now()); err != nil {
		t.Errorf("err = %v", err)
	}
	if len(be.destroyed) != 0 || logs.Len() != 0 {
		t.Errorf("destroyed=%v logs=%q, want nothing on shutdown", be.destroyed, logs.String())
	}
}
