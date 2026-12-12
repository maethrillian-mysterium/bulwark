package updater

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/snapshot"
)

// listingBackend fails every Destroy and reports a fixed List result.
type listingBackend struct {
	failingDestroyBackend
	listed  []snapshot.Snapshot
	listErr error
	ident   string
	listFor []string
}

func (l *listingBackend) List(_ context.Context, target string) ([]snapshot.Snapshot, error) {
	l.listFor = append(l.listFor, target)
	return l.listed, l.listErr
}
func (l *listingBackend) Identity() string { return l.ident }

func prunedStore(t *testing.T, rec RetainedSnapshot) (*RetentionStore, time.Time) {
	t.Helper()
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	rec.RetainedAt = t0
	store := NewRetentionStore(t.TempDir())
	if err := store.Put(rec); err != nil {
		t.Fatal(err)
	}
	return store, t0
}

// Destroy fails but the backend no longer lists the snapshot: the record is
// dropped instead of being stuck forever.
func TestPrune_DestroyFailsSnapshotGoneDropsRecord(t *testing.T) {
	store, t0 := prunedStore(t, RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", Target: "tank/a"})
	be := &listingBackend{failingDestroyBackend: failingDestroyBackend{err: errors.New("no such snapshot")}}
	u := &Updater{Snapshots: be, Retention: store, Now: func() time.Time { return t0.Add(time.Hour) }}
	if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute)); err != nil {
		t.Fatalf("err = %v", err)
	}
	if recs, _ := store.List(); len(recs) != 0 {
		t.Errorf("record kept although the snapshot is gone: %v", recs)
	}
	if len(be.listFor) != 1 || be.listFor[0] != "tank/a" {
		t.Errorf("List asked for %v, want the recorded target", be.listFor)
	}
}

func TestPrune_DestroyFailsStillListedOrListErrorKeepsRecord(t *testing.T) {
	for name, be := range map[string]*listingBackend{
		"still listed": {listed: []snapshot.Snapshot{{ID: "s"}}},
		"list errors":  {listErr: errors.New("backend down")},
	} {
		be.failingDestroyBackend = failingDestroyBackend{err: errors.New("busy")}
		store, t0 := prunedStore(t, RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", Target: "tank/a"})
		u := &Updater{Snapshots: be, Retention: store, Now: func() time.Time { return t0.Add(time.Hour) }}
		if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute)); err == nil {
			t.Errorf("%s: want the destroy error reported", name)
		}
		if recs, _ := store.List(); len(recs) != 1 {
			t.Errorf("%s: record dropped: %v", name, recs)
		}
	}
}

// retainSnapshot stores the target and the backend identity.
func TestRetention_RecordsTargetAndIdentity(t *testing.T) {
	store := NewRetentionStore(t.TempDir())
	be := &listingBackend{ident: "pve1/lxc/101"}
	u := &Updater{Snapshots: be, Retention: store}
	res := &Result{SnapshotID: "s1"}
	u.retainSnapshot(context.Background(), res, "app", "tank/app", slog.Default())
	recs, _ := store.List()
	if len(recs) != 1 || recs[0].Target != "tank/app" || recs[0].Identity != "pve1/lxc/101" || !res.SnapshotRetained {
		t.Fatalf("records = %+v retained=%v", recs, res.SnapshotRetained)
	}
}

// A record made under another backend identity is never destroyed through
// the current backend.
func TestPrune_IdentityMismatchKeepsRecord(t *testing.T) {
	store, t0 := prunedStore(t, RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake", Identity: "pve1/lxc/101"})
	be := &listingBackend{ident: "pve2/lxc/101"}
	u := &Updater{Snapshots: be, Retention: store, Now: func() time.Time { return t0.Add(time.Hour) }}
	if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(be.destroyed) != 0 {
		t.Errorf("destroyed %v through a different backend identity", be.destroyed)
	}
	if recs, _ := store.List(); len(recs) != 1 {
		t.Errorf("record dropped: %v", recs)
	}
	// Same identity: destroyed.
	be.ident, be.failingDestroyBackend.err = "pve1/lxc/101", nil
	if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(be.destroyed) != 1 {
		t.Errorf("matching identity not destroyed: %v", be.destroyed)
	}
}

// The total prune budget stops the pass; unreached records stay.
func TestPrune_BudgetStopsPass(t *testing.T) {
	old := retainedPruneBudget
	retainedPruneBudget = -time.Second
	t.Cleanup(func() { retainedPruneBudget = old })
	store, t0 := prunedStore(t, RetainedSnapshot{Container: "a", SnapshotID: "s", Backend: "fake"})
	be := &fakeSnapshotBackend{}
	u := &Updater{Snapshots: be, Retention: store, Now: func() time.Time { return t0.Add(time.Hour) }}
	if err := u.PruneRetainedSnapshots(context.Background(), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(be.destroyed) != 0 {
		t.Errorf("destroyed past the budget: %v", be.destroyed)
	}
	if recs, _ := store.List(); len(recs) != 1 {
		t.Errorf("record dropped: %v", recs)
	}
}
