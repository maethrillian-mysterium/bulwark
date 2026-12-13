package updater

import (
	"context"
	"strings"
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

// A journal entry that no longer names the snapshot (healthy, SnapshotID
// cleared) must not make recovery drop a lease that still names snapshot S:
// S may exist and need the old image. The sweep turns the lease into a pin.
func TestRecover_LeaseNamingOtherSnapshotIsKeptAndSweepPins(t *testing.T) {
	const snapS = "tank/app@s"
	o, n := imgID("o"), imgID("n")
	u, store, d, _ := recoveryWithLease(t, JournalEntry{Phase: PhaseHealthy, NewID: "new-app", OldImageID: o}, boolp(true))
	leases := leasesOf(t, store)
	if len(leases) != 1 {
		t.Fatalf("leases = %+v", leases)
	}
	if err := store.AttachSnapshot(leases[0], snapS, "fake", ""); err != nil {
		t.Fatal(err)
	}
	// The superseded records: o (naming S, which has no retention record)
	// and a newer rollback image n.
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if err := store.Put(SupersededImage{Container: "app", ImageID: o, SupersededAt: base, SnapshotID: snapS, Backend: "fake"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(SupersededImage{Container: "app", ImageID: n, SupersededAt: base.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	u.Retention = NewRetentionStore(t.TempDir())

	if r := recoverOne(t, u, d); r.Action != RecoveryCompleted {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if got := leasesOf(t, store); len(got) != 1 || got[0].SnapshotID != snapS {
		t.Fatalf("lease naming %s was dropped: %+v", snapS, got)
	}

	sweep, fd := sweeper(store)
	sweep.Retention = u.Retention
	if _, err := sweep.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	pins := pinsOf(t, store)
	if len(pins) != 1 || pins[0].ImageID != o || pins[0].SnapshotID != snapS {
		t.Fatalf("pins = %+v", pins)
	}
	for _, id := range fd.removedImages {
		if id == o {
			t.Fatal("removed the image behind snapshot S")
		}
	}
}

// Two journal entries for one container: recovery drops the leases that
// name a snapshot it destroyed or pinned (or none), and keeps one naming
// any other snapshot.
func TestRecover_StaleEarlierEntrySameContainerLeasesBySnapshot(t *testing.T) {
	d := crashState(t, nil)
	u := fastUpdater(d)
	u.Snapshots = &fakeSnapshotBackend{}
	store := NewImageCleanupStore(t.TempDir())
	u.ImageCleanup = store
	j := journalWith(JournalEntry{Phase: PhaseStopping, SnapshotID: "tank/app@s1", OldImageID: imgID("o")})
	j.entries["gone-id"] = JournalEntry{Container: "app", OldID: "gone-id", Phase: PhaseStopping, SnapshotID: "tank/app@s2", OldImageID: imgID("q")}
	u.Journal = j

	now := time.Now()
	attach := func(image, snap string) {
		l, err := store.Lease("app", image, now)
		if err != nil {
			t.Fatal(err)
		}
		if snap != "" {
			if err := store.AttachSnapshot(l, snap, "fake", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	attach(imgID("a"), "tank/app@s1") // destroyed by recovery
	attach(imgID("b"), "tank/app@s2") // pinned by recovery
	attach(imgID("c"), "")            // names no snapshot
	attach(imgID("d"), "tank/app@s3") // some other snapshot

	if _, err := u.Recover(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	got := leasesOf(t, store)
	if len(got) != 1 || got[0].SnapshotID != "tank/app@s3" {
		t.Fatalf("leases left = %+v, want only the one naming s3", got)
	}
}

// The "image cleanup is blocked" advice goes into the Recovery note only
// when the sweep is on; the marker is written either way.
func TestRecover_BlockedNoteOnlyWhenSweepOn(t *testing.T) {
	for _, sweepOn := range []bool{true, false} {
		u, store, d, _ := recoveryWithLease(t, JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"}, boolp(true))
		d.old().Image = ""
		u.ImageCleanupSweep = sweepOn
		r := recoverOne(t, u, d)
		if got := strings.Contains(r.Note, "image cleanup is blocked"); got != sweepOn {
			t.Errorf("sweep %v: note %q", sweepOn, r.Note)
		}
		if blocked, _ := store.Blocked(); !blocked {
			t.Errorf("sweep %v: marker missing", sweepOn)
		}
	}
}
