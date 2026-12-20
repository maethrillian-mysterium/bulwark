package main

import (
	"context"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
)

// cycleSnap is a snapshot backend that hands out real ids and never loses
// the snapshot it restored.
type cycleSnap struct{ taken, restored, destroyed []string }

func (c *cycleSnap) Name() string                   { return "cyclefake" }
func (c *cycleSnap) Available(context.Context) bool { return true }
func (c *cycleSnap) Snapshot(_ context.Context, target, label string) (string, error) {
	id := target + "@bulwark-" + label
	c.taken = append(c.taken, id)
	return id, nil
}
func (c *cycleSnap) Restore(_ context.Context, id string) error {
	c.restored = append(c.restored, id)
	return nil
}
func (c *cycleSnap) Destroy(_ context.Context, id string) error {
	c.destroyed = append(c.destroyed, id)
	return nil
}
func (c *cycleSnap) List(context.Context, string) ([]snapshot.Snapshot, error) { return nil, nil }

// A real scan cycle whose apply rolls back cleanly keeps its restored
// snapshot, so the image the container ran is pinned; two later successful
// updates then never remove that image.
func TestRunScanCycle_PinnedImageSurvivesLaterUpdates(t *testing.T) {
	a, b, c := imgHex("a"), imgHex("b"), imgHex("c")
	h := newImgCycleHarness(t, docker.HealthUnhealthy, a)
	snap := &cycleSnap{}
	h.upd.Snapshots = snap
	dataset := "tank/data/sonarr"
	h.overrides = func(string) configstore.ContainerOverride {
		return configstore.ContainerOverride{SnapshotDataset: &dataset}
	}

	// Cycle 1: the new container is unhealthy, the apply rolls back cleanly.
	h.next("id-0", b)
	h.stub.runningAfterPull = []docker.Container{{ID: "id-0", Name: "sonarr", ImageID: a}}
	oc := h.cycle().Applies["sonarr"]
	if oc.Success || !oc.RolledBack {
		t.Fatalf("cycle 1 must roll back, got %+v", oc)
	}
	if len(snap.restored) != 1 || len(snap.destroyed) != 0 {
		t.Fatalf("setup: restored=%v destroyed=%v; a clean rollback keeps the snapshot", snap.restored, snap.destroyed)
	}
	var pin *struct{ image, snap string }
	l, err := h.store.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range l {
		if r.Pinned {
			pin = &struct{ image, snap string }{r.ImageID, r.SnapshotID}
		}
	}
	if pin == nil || pin.image != a || pin.snap != snap.taken[0] {
		t.Fatalf("records = %+v, want a pin of %s for snapshot %v", l, a, snap.taken)
	}

	// A digest that rolled back is held, so each later update targets a new
	// registry digest.
	newDigest := func(d string) {
		h.scn.Registry.(*fakeRegistry).digests["lscr.io/linuxserver/sonarr:4.0.10-ls45"] = d
		results, err := h.scn.Scan(context.Background(), false)
		if err != nil {
			t.Fatal(err)
		}
		pinResults(t, h.st, results)
	}

	// Cycles 2 and 3: healthy updates a -> b -> c.
	h.stub.startupHealth = docker.HealthHealthy
	newDigest("sha256:new2")
	h.cur = a
	h.next("id-0", b)
	if oc := h.cycle().Applies["sonarr"]; !oc.Success {
		t.Fatalf("cycle 2 did not apply: %+v", oc)
	}
	h.cur = b
	newDigest("sha256:new3")
	h.next("new-sonarr", c)
	if oc := h.cycle().Applies["sonarr"]; !oc.Success {
		t.Fatalf("cycle 3 did not apply: %+v", oc)
	}
	for _, id := range h.stub.removedImages {
		if id == a {
			t.Fatalf("removed the pinned image %s (removed: %v)", a, h.stub.removedImages)
		}
	}
	found := false
	l, _ = h.store.List()
	for _, r := range l {
		found = found || (r.Pinned && r.ImageID == a)
	}
	if !found {
		t.Fatalf("the pin was lost: %+v", l)
	}
}
