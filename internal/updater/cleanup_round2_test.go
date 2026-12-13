package updater

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/docker"
)

func allRecords(t *testing.T, s ImageCleanupStorer) []SupersededImage {
	t.Helper()
	l, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func leasesOf(t *testing.T, s ImageCleanupStorer) []SupersededImage {
	t.Helper()
	var out []SupersededImage
	for _, r := range allRecords(t, s) {
		if r.Lease {
			out = append(out, r)
		}
	}
	return out
}

// failingPut fails Put (a pin or a superseded record) but leases and the
// marker still go to the real store.
type failingPut struct{ ImageCleanupStorer }

func (failingPut) Put(SupersededImage) error { return errors.New("disk full") }

// A pin that cannot be recorded fails closed: warning, Error log, marker,
// and the sweep then removes nothing and says how to clear it.
func TestCleanup_PinFailureWritesMarkerAndBlocksSweep(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	f := newCleanupFixture(t, a, b)
	f.u.Snapshots = &fakeSnapshotBackend{}
	var logs strings.Builder
	f.u.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	f.u.ImageCleanup = failingPut{f.store}
	f.fd.failurePoints = map[string]error{"start:c1": errors.New("oom"), "remove:c1": errors.New("busy")}
	res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeRollbackFailed {
		t.Fatalf("setup: %+v", res)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, "\n"), "could not pin") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("want an Error log: %s", logs.String())
	}
	if blocked, _ := f.store.Blocked(); !blocked {
		t.Fatal("marker not written")
	}
	// The sweep removes nothing and logs how to clear it.
	store := seedStore(t, rec("x", imgID("c"), 0), rec("x", imgID("d"), 1))
	if err := store.MarkBlocked("test"); err != nil {
		t.Fatal(err)
	}
	var sweepLogs strings.Builder
	u, fd := sweeper(store)
	u.Logger = slog.New(slog.NewTextHandler(&sweepLogs, nil))
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("blocked sweep: removed=%v err=%v", removed, err)
	}
	if !strings.Contains(sweepLogs.String(), "level=WARN") || !strings.Contains(sweepLogs.String(), "delete the marker") {
		t.Errorf("want a Warn explaining the marker: %s", sweepLogs.String())
	}
	if err := os.Remove(filepath.Join(filepath.Dir(store.path), imageCleanupBlocked)); err != nil {
		t.Fatal(err)
	}
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 1 {
		t.Fatalf("after clearing the marker: removed=%v err=%v", removed, err)
	}
}

// A fresh lease blocks the sweep (Info); a stale lease is ignored and dropped.
func TestCleanup_LeaseBlocksSweepAndStaleLeaseIsDropped(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	store := seedStore(t, rec("x", a, 0), rec("x", b, 1))
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	u, fd := sweeper(store)
	u.Now = func() time.Time { return now }
	var logs strings.Builder
	u.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	if _, err := store.Lease("y", imgID("y"), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("fresh lease: removed=%v err=%v", removed, err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "in flight") {
		t.Errorf("want a Warn line: %s", logs.String())
	}
	if len(leasesOf(t, store)) != 1 {
		t.Fatal("a fresh lease must be kept")
	}

	// Age it past 24h: ignored, dropped, and the sweep proceeds.
	u.Now = func() time.Time { return now.Add(24 * time.Hour) }
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 1 || removed[0] != a {
		t.Fatalf("stale lease: removed=%v err=%v", removed, err)
	}
	if len(leasesOf(t, store)) != 0 {
		t.Error("stale lease not dropped")
	}
}

// Leases are never candidates, never the newest, never trimmed by the cap.
func TestCleanup_LeaseIsNeverCandidateNewestOrTrimmed(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	store := seedStore(t, rec("x", a, 0), rec("x", b, 1))
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	// Many stale-but-not-yet-expired leases would block; use ones that are
	// stale so the sweep runs, and check the records for x are intact.
	for i := 0; i < maxSupersededPerContainer+3; i++ {
		if _, err := store.Lease("x", imgID("x"), now.Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := sweeper(store)
	u.Now = func() time.Time { return now }
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 1 || removed[0] != a {
		t.Fatalf("removed=%v err=%v; the newest real record %s must stay", removed, err, b)
	}
	// The stale leases became ONE pin of their image (deduplicated).
	got := store2List(t, store)
	if len(got) != 2 || got[0].ImageID != b || !got[1].Pinned || got[1].ImageID != imgID("x") {
		t.Fatalf("records = %+v", got)
	}
}

// The lease is held during Apply and dropped on success, on rollback and on
// an early failure.
func TestApply_LeaseHeldThenDropped(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	t.Run("success", func(t *testing.T) {
		f := newCleanupFixture(t, a, b)
		var during int
		f.u.Docker = &removeSpy{imgDocker: f.fd, onRemove: func(string) { during = len(leasesOf(t, f.store)) }}
		if res := f.update("old-id"); res.Outcome != OutcomeApplied {
			t.Fatal(res)
		}
		if during != 1 {
			t.Errorf("leases while applying = %d, want 1", during)
		}
		if n := len(leasesOf(t, f.store)); n != 0 {
			t.Errorf("leases after success = %d", n)
		}
	})
	t.Run("rollback", func(t *testing.T) {
		f := newCleanupFixture(t, a, b)
		f.fd.failurePoints = map[string]error{"start:c1": errors.New("oom")}
		if res := f.update("old-id"); res.Outcome != OutcomeRolledBack {
			t.Fatalf("setup: %+v", res)
		}
		if n := len(leasesOf(t, f.store)); n != 0 {
			t.Errorf("leases after rollback = %d", n)
		}
	})
	t.Run("early failure", func(t *testing.T) {
		f := newCleanupFixture(t, a, b)
		f.fd.failurePoints = map[string]error{"pull": errors.New("manifest unknown")}
		if res := f.update("old-id"); res.Err == nil {
			t.Fatal("setup: want a pull error")
		}
		if n := len(leasesOf(t, f.store)); n != 0 {
			t.Errorf("leases after a pull failure = %d", n)
		}
	})
}

// A lease that cannot be written aborts nothing but writes the marker.
func TestApply_LeaseFailureBlocksSweepButUpdates(t *testing.T) {
	f := newCleanupFixture(t, imgID("a"), imgID("b"))
	f.u.ImageCleanup = leaseFails{f.store}
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("a lease failure must not abort the update: %+v", res)
	}
	if blocked, _ := f.store.Blocked(); !blocked {
		t.Fatal("marker not written")
	}
}

type leaseFails struct{ ImageCleanupStorer }

func (leaseFails) Lease(string, string, time.Time) (SupersededImage, error) {
	return SupersededImage{}, errors.New("disk full")
}

// An update that destroyed its snapshot (stop failed, or the create failed so
// the unused snapshot was destroyed) pins nothing.
func TestApply_DestroyedSnapshotIsNotPinned(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	opts := ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"}
	for name, fp := range map[string]map[string]error{
		"recoverBeforeCreate (stop fails)": {"stop:old-id": errors.New("daemon down")},
		"destroyUnused (create fails)":     {"create": errors.New("name in use")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCleanupFixture(t, a, b)
			snap := &fakeSnapshotBackend{}
			f.u.Snapshots = snap
			f.u.stopSettle = time.Millisecond
			f.fd.failurePoints = fp
			res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", opts)
			if len(snap.destroyed) != 1 || !res.SnapshotDestroyed {
				t.Fatalf("setup: destroyed=%v SnapshotDestroyed=%v res=%+v", snap.destroyed, res.SnapshotDestroyed, res)
			}
			if l := f.records(); len(l) != 0 {
				t.Fatalf("pinned a destroyed snapshot's image: %+v", l)
			}
		})
	}
}

// The pin runs after settleDependents downgrades a clean rollback to
// OutcomeRollbackFailed (defer order).
func TestApply_PinRunsAfterSettleDependentsDowngrade(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	fd.failurePoints = map[string]error{"start:d-id": errors.New("no netns")}
	fd.containers["p-id"].Image = imgID("a")
	store := NewImageCleanupStore(t.TempDir())
	u.ImageCleanup = store
	u.Snapshots = &fakeSnapshotBackend{}
	res := u.ApplyWithOptions(context.Background(), "p-id", ndTarget, ApplyOptions{SnapshotTarget: "tank/data/app", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeRollbackFailed {
		t.Fatalf("setup: outcome %s err %v", res.Outcome, res.Err)
	}
	var pins []SupersededImage
	for _, r := range allRecords(t, store) {
		if r.Pinned {
			pins = append(pins, r)
		}
	}
	if len(pins) != 1 || pins[0].ImageID != imgID("a") {
		t.Fatalf("pins = %+v", pins)
	}
	if n := len(leasesOf(t, store)); n != 0 {
		t.Errorf("lease left behind: %d", n)
	}
}

// RemoveImages never drops a pinned record, even for its own image.
func TestImageCleanupStore_RemoveImagesKeepsPinned(t *testing.T) {
	a := imgID("a")
	store := NewImageCleanupStore(t.TempDir())
	if err := store.Put(SupersededImage{Container: "x", ImageID: a, Pinned: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(SupersededImage{Container: "x", ImageID: a}); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveImages([]string{a}); err != nil {
		t.Fatal(err)
	}
	got := allRecords(t, store)
	if len(got) != 1 || !got[0].Pinned {
		t.Fatalf("records = %+v, want only the pinned one", got)
	}
}
