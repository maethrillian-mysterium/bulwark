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

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

func pinsOf(t *testing.T, s ImageCleanupStorer) []SupersededImage {
	t.Helper()
	var out []SupersededImage
	for _, r := range allRecords(t, s) {
		if r.Pinned {
			out = append(out, r)
		}
	}
	return out
}

// A stale lease (old, undated, or dated in the future) becomes a pin of its
// image, with its snapshot fields, instead of vanishing; a Warn names it.
func TestCleanup_StaleLeaseBecomesPin(t *testing.T) {
	a, b, x := imgID("a"), imgID("b"), imgID("x")
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	cases := map[string]time.Time{
		"older than 24h": now.Add(-25 * time.Hour),
		"future":         now.Add(10 * time.Minute),
		"undated":        {},
	}
	for name, at := range cases {
		t.Run(name, func(t *testing.T) {
			store := seedStore(t, rec("s", a, 0), rec("s", b, 1), rec("s", imgID("c"), 2))
			store.Now = func() time.Time { return now }
			lease, err := store.Lease("y", x, at)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.AttachSnapshot(lease, "tank/y@pre", "fake", "id1"); err != nil {
				t.Fatal(err)
			}
			u, fd := sweeper(store)
			u.Now = func() time.Time { return now }
			var logs strings.Builder
			u.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			if _, err := u.CleanupSupersededImages(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			if len(leasesOf(t, store)) != 0 {
				t.Error("stale lease left behind")
			}
			pins := pinsOf(t, store)
			if len(pins) != 1 || pins[0].ImageID != x || pins[0].SnapshotID != "tank/y@pre" || pins[0].Backend != "fake" || pins[0].Identity != "id1" {
				t.Fatalf("pins = %+v", pins)
			}
			if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "converted into a pin") {
				t.Errorf("want a Warn line: %s", logs.String())
			}
			for _, id := range fd.removedImages {
				if id == x {
					t.Fatalf("removed the pinned image")
				}
			}
		})
	}
}

// A stale lease without an image cannot be a pin: the sweep writes the marker
// and removes nothing.
func TestCleanup_StaleLeaseWithoutImageBlocks(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	store := seedStore(t, rec("s", a, 0), rec("s", b, 1))
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	store.Now = func() time.Time { return now.Add(-48 * time.Hour) } // so Lease keeps it
	if _, err := store.Lease("y", "", now.Add(-30*time.Hour)); err != nil {
		t.Fatal(err)
	}
	store.Now = func() time.Time { return now }
	u, fd := sweeper(store)
	u.Now = func() time.Time { return now }
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	blocked, p := store.Blocked()
	if !blocked {
		t.Fatal("no marker written")
	}
	b2, _ := os.ReadFile(p)
	if !strings.Contains(string(b2), "named no image") {
		t.Errorf("marker = %q", b2)
	}
}

// The crash window between recording the superseded image (with a SnapshotID)
// and retainSnapshot: the record names a snapshot that has no retention
// record, so on its own the image looks removable. The lease, still present
// after the crash, becomes a pin of that image once stale.
func TestCleanup_CrashBeforeRetainStillProtectsOldImage(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	store := NewImageCleanupStore(t.TempDir())
	store.Now = func() time.Time { return now.Add(-30 * time.Hour) }
	lease, err := store.Lease("s", a, now.Add(-30*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AttachSnapshot(lease, "tank/s@pre", "fake", ""); err != nil {
		t.Fatal(err)
	}
	// The superseded record, written right before the crash; its snapshot was
	// never retained.
	if err := store.Put(SupersededImage{Container: "s", ImageID: a, SnapshotID: "tank/s@pre", Backend: "fake"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(SupersededImage{Container: "s", ImageID: b}); err != nil {
		t.Fatal(err)
	}
	store.Now = func() time.Time { return now }
	u, fd := sweeper(store)
	u.Now = func() time.Time { return now }
	u.Retention = NewRetentionStore(t.TempDir()) // empty: the snapshot has no retention record
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v; the crashed update's old image must stay", removed, err)
	}
	if pins := pinsOf(t, store); len(pins) != 1 || pins[0].ImageID != a {
		t.Fatalf("pins = %+v", pins)
	}
}

// The lease carries the old image from the start and the snapshot once taken.
func TestApply_LeaseCarriesImageAndSnapshot(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	f := newCleanupFixture(t, a, b)
	f.u.Snapshots = &fakeSnapshotBackend{}
	var seen []SupersededImage
	f.u.Docker = &removeSpy{imgDocker: f.fd, onRemove: func(string) { seen = leasesOf(t, f.store) }}
	res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeApplied {
		t.Fatalf("setup: %+v", res)
	}
	if len(seen) != 1 || seen[0].ImageID != a || seen[0].SnapshotID != res.SnapshotID || seen[0].Backend != "fake" {
		t.Fatalf("lease during the update = %+v (snapshot %q)", seen, res.SnapshotID)
	}
}

// A lease that cannot be written is a result warning too.
func TestApply_LeaseFailureIsAResultWarning(t *testing.T) {
	f := newCleanupFixture(t, imgID("a"), imgID("b"))
	f.u.ImageCleanup = leaseFails{f.store}
	res := f.update("old-id")
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "apply lease") {
		t.Fatalf("warnings = %v", res.Warnings)
	}
}

// Every blocking reason is appended as its own timestamped line.
func TestImageCleanupStore_MarkBlockedAppends(t *testing.T) {
	store := NewImageCleanupStore(t.TempDir())
	store.Now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }
	for _, r := range []string{"first\nreason", "second"} {
		if err := store.MarkBlocked(r); err != nil {
			t.Fatal(err)
		}
	}
	_, p := store.Blocked()
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "2026-05-01T12:00:00Z first") || !strings.HasSuffix(lines[1], "second") {
		t.Fatalf("marker lines = %q", lines)
	}
}

// A snapshot that is neither destroyed nor retained is kept untracked: its
// image is pinned whatever the outcome (here: applied, destroy failed).
type destroyFails struct{ *fakeSnapshotBackend }

func (destroyFails) Destroy(context.Context, string) error { return errors.New("busy") }

func TestApply_AppliedWithUndestroyableSnapshotPins(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	f := newCleanupFixture(t, a, b)
	f.u.Snapshots = destroyFails{&fakeSnapshotBackend{}}
	res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeApplied || res.SnapshotDestroyed || res.SnapshotRetained {
		t.Fatalf("setup: %+v", res)
	}
	if pins := pinsOf(t, f.store); len(pins) != 1 || pins[0].ImageID != a || pins[0].SnapshotID != res.SnapshotID {
		t.Fatalf("pins = %+v", pins)
	}
}

// Put trims, under its lock, only the oldest unreferenced records beyond the
// cap; never the newest, a pin, a lease, or a record naming a snapshot. It
// also deduplicates pins.
func TestImageCleanupStore_PutTrimsOnlyUnreferencedAndDedupesPins(t *testing.T) {
	store := NewImageCleanupStore(t.TempDir())
	store.Now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }
	pin := SupersededImage{Container: "x", ImageID: imgID("9"), Pinned: true, SnapshotID: "s", Backend: "fake"}
	for i := 0; i < 2; i++ {
		if err := store.Put(pin); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(pinsOf(t, store)); n != 1 {
		t.Fatalf("pins = %d, want 1 (deduplicated)", n)
	}
	if _, err := store.Lease("x", imgID("8"), store.now()); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(SupersededImage{Container: "x", ImageID: imgID("1"), SnapshotID: "held", Backend: "fake"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxSupersededPerContainer+5; i++ {
		if err := store.Put(SupersededImage{Container: "x", ImageID: imgID(string(rune('a' + i%6)))}); err != nil {
			t.Fatal(err)
		}
	}
	var plain, held, pins, leases int
	var newest SupersededImage
	for _, r := range allRecords(t, store) {
		switch {
		case r.Pinned:
			pins++
		case r.Lease:
			leases++
		case r.SnapshotID != "":
			held++
		default:
			plain++
		}
		if !r.Pinned && !r.Lease && r.Seq > newest.Seq {
			newest = r
		}
	}
	if pins != 1 || leases != 1 || held != 1 || plain != maxSupersededPerContainer {
		t.Fatalf("pins=%d leases=%d held=%d plain=%d", pins, leases, held, plain)
	}
	if newest.ImageID != imgID(string(rune('a'+(maxSupersededPerContainer+4)%6))) {
		t.Fatalf("newest record lost: %+v", newest)
	}
}

// Put converts a stale lease (same rule as the sweep) under its lock.
func TestImageCleanupStore_PutAndLeaseConvertStaleLeases(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	store := NewImageCleanupStore(t.TempDir())
	store.Now = func() time.Time { return now }
	if _, err := store.Lease("x", imgID("a"), now.Add(-30*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Lease("y", imgID("b"), now); err != nil { // converts x's
		t.Fatal(err)
	}
	if pins := pinsOf(t, store); len(pins) != 1 || pins[0].Container != "x" || len(leasesOf(t, store)) != 1 {
		t.Fatalf("after Lease: %+v", allRecords(t, store))
	}
	store.Now = func() time.Time { return now.Add(30 * time.Hour) }
	if err := store.Put(SupersededImage{Container: "z", ImageID: imgID("c")}); err != nil { // converts y's
		t.Fatal(err)
	}
	if len(pinsOf(t, store)) != 2 || len(leasesOf(t, store)) != 0 {
		t.Fatalf("after Put: %+v", allRecords(t, store))
	}
}

// mutateOnList runs mutate when List is called for the n-th time.
type mutateOnList struct {
	ImageCleanupStorer
	n      int
	at     int
	mutate func()
}

func (m *mutateOnList) List() ([]SupersededImage, error) {
	m.n++
	if m.n == m.at {
		m.mutate()
	}
	return m.ImageCleanupStorer.List()
}

// Check-then-act: before each RemoveImage the store is re-read; a lease, a
// pin of the candidate, or the candidate becoming a newest record stops the
// pass.
func TestCleanup_RecheckBeforeEachRemovalStopsPass(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	cases := map[string]func(s *ImageCleanupStore) error{
		"fresh lease": func(s *ImageCleanupStore) error {
			_, err := s.Lease("other", imgID("e"), s.now())
			return err
		},
		"candidate pinned": func(s *ImageCleanupStore) error {
			return s.Put(SupersededImage{Container: "other", ImageID: b, Pinned: true})
		},
		"candidate newest of another container": func(s *ImageCleanupStore) error {
			return s.Put(SupersededImage{Container: "other", ImageID: b})
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			store := seedStore(t, rec("s", a, 0), rec("s", b, 1), rec("s", c, 2))
			store.Now = func() time.Time { return t0 }
			// List #1 is the sweep's, #2 the recheck before a, #3 the one before b.
			w := &mutateOnList{ImageCleanupStorer: store, at: 3}
			w.mutate = func() {
				if err := mut(store); err != nil {
					t.Error(err)
				}
			}
			u, fd := sweeper(w)
			u.Now = func() time.Time { return t0 }
			removed, err := u.CleanupSupersededImages(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(removed) != 1 || removed[0] != a || len(fd.removedImages) != 1 {
				t.Fatalf("removed=%v calls=%v; only the first candidate may go", removed, fd.removedImages)
			}
		})
	}
}

var _ = docker.Container{}
