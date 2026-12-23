package main

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// imgCycleHarness drives real runScanCycle cycles over a real *updater.Updater
// wrapped around the in-memory stubUpdaterDocker, the way the existing
// scan_apply tests do. newApplyUpdater is not used: it needs a concrete
// *docker.Client, so the updater is built literally and given the same
// ImageCleanupStore attachImageCleanup would attach.
type imgCycleHarness struct {
	t     *testing.T
	st    *store.Store
	fd    *fakeDocker
	stub  *stubUpdaterDocker
	store *updater.ImageCleanupStore
	scn   *scanner.Scanner
	upd   *updater.Updater
	cur   string // the container's current image ID
	// overrides, when set, is the per-container snapshot override lookup.
	overrides snapshotOverrideLookup
}

func newImgCycleHarness(t *testing.T, health docker.HealthStatus, startImage string) *imgCycleHarness {
	t.Helper()
	ref := "lscr.io/linuxserver/sonarr:4.0.10-ls45"
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "id-0", Name: "sonarr", Image: ref, ImageID: "sha256:l1", Labels: map[string]string{}}},
		images:     map[string]*docker.ImageInspect{"sha256:l1": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}}},
	}
	fr := &fakeRegistry{digests: map[string]string{ref: "sha256:new"}}
	insp := sampleUpdaterInspect("id-0", "sonarr", ref)
	insp.Image = startImage
	stub := &stubUpdaterDocker{
		startupHealth: health,
		containers:    map[string]*docker.ContainerInspect{"id-0": insp},
		createdAs:     map[string]*docker.ContainerInspect{},
	}
	cleanup := updater.NewImageCleanupStore(t.TempDir())
	upd := &updater.Updater{
		Docker: stub, ImageCleanup: cleanup, ImageCleanupSweep: true,
		HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond,
	}
	scn := &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: config.Defaults()}
	h := &imgCycleHarness{t: t, st: openStore(t), fd: fd, stub: stub, store: cleanup, scn: scn, upd: upd, cur: startImage}
	results, err := scn.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	pinResults(t, h.st, results)
	return h
}

// next makes the next update land on image newImage and the container carry
// the id of the one the previous cycle created.
func (h *imgCycleHarness) next(id, newImage string) {
	h.fd.containers[0].ID = id
	if _, ok := h.stub.containers[id]; !ok {
		in := sampleUpdaterInspect(id, "sonarr", "lscr.io/linuxserver/sonarr:4.0.10-ls45")
		in.Image = h.cur
		h.stub.containers[id] = in
	}
	tmpl := sampleUpdaterInspect("tmpl", "sonarr", "lscr.io/linuxserver/sonarr:4.0.10-ls45")
	tmpl.Image = newImage
	h.stub.createdAs["sonarr"] = tmpl
	h.stub.runningAfterPull = []docker.Container{{ID: "new-sonarr", Name: "sonarr", ImageID: newImage}}
}

func (h *imgCycleHarness) cycle() scanCycleResult {
	h.t.Helper()
	res, err := runScanCycle(context.Background(), scanCycleConfig{
		Scanner: h.scn, Updater: h.upd, Apply: true, Store: h.st, Gate: scanGate(), SnapshotOverrides: h.overrides,
		Now: func() time.Time { return time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC) }, Logger: slog.Default(),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return res
}

func (h *imgCycleHarness) recordedImages() []string {
	h.t.Helper()
	l, err := h.store.List()
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range l {
		out = append(out, r.ImageID)
	}
	return out
}

// Two real apply cycles: the first records the superseded image and removes
// nothing (it is the rollback image); the second removes only that first
// image.
func TestRunScanCycle_ImageCleanupAcrossUpdates(t *testing.T) {
	a, b, c := imgHex("a"), imgHex("b"), imgHex("c")
	h := newImgCycleHarness(t, docker.HealthHealthy, a)

	h.next("id-0", b)
	res := h.cycle()
	if oc := res.Applies["sonarr"]; !oc.Success {
		t.Fatalf("cycle 1 did not apply: %+v", res.Applies)
	}
	if got := h.recordedImages(); len(got) != 1 || got[0] != a {
		t.Fatalf("cycle 1 records = %v, want [%s]", got, a)
	}
	if len(h.stub.removedImages) != 0 {
		t.Fatalf("cycle 1 removed %v; the superseded image is the rollback image", h.stub.removedImages)
	}

	h.cur = b
	h.next("new-sonarr", c)
	res = h.cycle()
	if oc := res.Applies["sonarr"]; !oc.Success {
		t.Fatalf("cycle 2 did not apply: %+v", res.Applies)
	}
	if len(h.stub.removedImages) != 1 || h.stub.removedImages[0] != a {
		t.Fatalf("cycle 2 removed %v, want only %s", h.stub.removedImages, a)
	}
	if got := h.recordedImages(); len(got) != 1 || got[0] != b {
		t.Fatalf("cycle 2 records = %v, want [%s]", got, b)
	}
}

// A cycle whose apply rolls back removes nothing for that container, even
// with two older removable records: the skip, keyed by the real res.Applies
// name, is what keeps them.
func TestRunScanCycle_ImageCleanupSkipsRolledBackContainer(t *testing.T) {
	x, y, w, z := imgHex("1"), imgHex("2"), imgHex("3"), imgHex("4")
	h := newImgCycleHarness(t, docker.HealthUnhealthy, z)
	for _, id := range []string{x, y, w} {
		if err := h.store.Put(updater.SupersededImage{Container: "sonarr", ImageID: id}); err != nil {
			t.Fatal(err)
		}
	}
	h.next("id-0", imgHex("5"))
	h.stub.runningAfterPull = []docker.Container{{ID: "id-0", Name: "sonarr", ImageID: z}} // rolled back: still on z
	res := h.cycle()
	oc, ok := res.Applies["sonarr"]
	if !ok || oc.Success || !oc.RolledBack {
		t.Fatalf("the apply must roll back, got %+v", res.Applies)
	}
	if len(h.stub.removedImages) != 0 {
		t.Fatalf("removed %v for a container whose update rolled back", h.stub.removedImages)
	}
	if got := h.recordedImages(); len(got) != 3 {
		t.Fatalf("records = %v, want the three seeded ones untouched", got)
	}
}

// With cleanup.images off (store attached, no sweep) real apply cycles still
// record every superseded image and never remove one.
func TestRunScanCycle_RecordsWithoutSweepWhenCleanupImagesOff(t *testing.T) {
	a, b, c := imgHex("a"), imgHex("b"), imgHex("c")
	h := newImgCycleHarness(t, docker.HealthHealthy, a)
	h.upd.ImageCleanupSweep = false

	h.next("id-0", b)
	if oc := h.cycle().Applies["sonarr"]; !oc.Success {
		t.Fatalf("cycle 1 did not apply: %+v", oc)
	}
	h.cur = b
	h.next("new-sonarr", c)
	if oc := h.cycle().Applies["sonarr"]; !oc.Success {
		t.Fatalf("cycle 2 did not apply: %+v", oc)
	}
	if got := h.recordedImages(); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("records = %v, want [%s %s]", got, a, b)
	}
	if len(h.stub.removedImages) != 0 {
		t.Fatalf("removed %v with cleanup.images off", h.stub.removedImages)
	}
}
