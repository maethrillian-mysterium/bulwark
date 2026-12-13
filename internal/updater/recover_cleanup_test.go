package updater

import (
	"testing"
	"time"
)

func recoveryWithLease(t *testing.T, e JournalEntry, newRunning *bool) (*Updater, *ImageCleanupStore, *policyDocker, *fakeSnapshotBackend) {
	t.Helper()
	d := crashState(t, newRunning)
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	store := NewImageCleanupStore(t.TempDir())
	u.ImageCleanup = store
	u.Journal = journalWith(e)
	if _, err := store.Lease("app", imgID("o"), time.Now()); err != nil {
		t.Fatal(err)
	}
	return u, store, d, snap
}

// Recovery that destroys the snapshot has nothing to pin: it drops the lease.
func TestRecover_DestroyedSnapshotDropsLeaseNoPin(t *testing.T) {
	u, store, d, snap := recoveryWithLease(t, JournalEntry{Phase: PhaseStopping, SnapshotID: "tank/app@s", OldImageID: imgID("o")}, nil)
	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack || len(snap.destroyed) != 1 {
		t.Fatalf("action %s destroyed %v", r.Action, snap.destroyed)
	}
	if n := len(leasesOf(t, store)); n != 0 {
		t.Errorf("lease not dropped: %d", n)
	}
	if p := pinsOf(t, store); len(p) != 0 {
		t.Errorf("unexpected pins: %+v", p)
	}
	if blocked, _ := store.Blocked(); blocked {
		t.Error("unexpected blocked marker")
	}
}

// A restored snapshot stays on disk: its old image is pinned, then the lease
// is dropped.
func TestRecover_KeptSnapshotPinsImageAndDropsLease(t *testing.T) {
	u, store, d, snap := recoveryWithLease(t, JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s", OldImageID: imgID("o")}, boolp(true))
	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack || len(snap.restored) != 1 || len(snap.destroyed) != 0 {
		t.Fatalf("action %s err %v restored %v destroyed %v", r.Action, r.Err, snap.restored, snap.destroyed)
	}
	pins := pinsOf(t, store)
	if len(pins) != 1 || pins[0].ImageID != imgID("o") || pins[0].SnapshotID != "tank/app@s" || pins[0].Container != "app" {
		t.Fatalf("pins = %+v", pins)
	}
	if n := len(leasesOf(t, store)); n != 0 {
		t.Errorf("lease not dropped: %d", n)
	}
}

// Without OldImageID in the journal the old container's own image is used;
// with neither, the sweep is blocked and the lease stays for the sweep.
func TestRecover_KeptSnapshotImageFallbackAndBlock(t *testing.T) {
	u, store, d, _ := recoveryWithLease(t, JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"}, boolp(true))
	d.old().Image = imgID("o")
	recoverOne(t, u, d)
	if pins := pinsOf(t, store); len(pins) != 1 || pins[0].ImageID != imgID("o") {
		t.Fatalf("fallback pins = %+v", pins)
	}

	u, store, d, _ = recoveryWithLease(t, JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"}, boolp(true))
	d.old().Image = ""
	recoverOne(t, u, d)
	if blocked, _ := store.Blocked(); !blocked {
		t.Error("no image ID must block the sweep")
	}
	if len(pinsOf(t, store)) != 0 || len(leasesOf(t, store)) != 1 {
		t.Errorf("pins %+v leases %+v", pinsOf(t, store), leasesOf(t, store))
	}
}

// A needs-human recovery that leaves the snapshot pins its image too.
func TestRecover_NeedsHumanWithSnapshotPins(t *testing.T) {
	u, store, d, _ := recoveryWithLease(t, JournalEntry{Phase: PhaseRepointing, NewID: "new-app", SnapshotID: "tank/app@s", OldImageID: imgID("o")}, boolp(true))
	if r := recoverOne(t, u, d); r.Action != RecoveryNeedsHuman {
		t.Fatalf("action %s", r.Action)
	}
	if pins := pinsOf(t, store); len(pins) != 1 || pins[0].ImageID != imgID("o") {
		t.Fatalf("pins = %+v", pins)
	}
}
