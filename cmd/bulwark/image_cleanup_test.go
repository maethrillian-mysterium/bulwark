package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/scheduler"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

func TestAttachImageCleanup(t *testing.T) {
	cfg := config.Defaults()
	u := &updater.Updater{}
	if err := attachImageCleanup(u, "", cfg, slog.Default()); err != nil || u.ImageCleanup != nil {
		t.Fatalf("off and no data dir: %v %v", err, u.ImageCleanup)
	}
	// Records and pins are written even with cleanup.images off; only the
	// sweep is gated.
	if err := attachImageCleanup(u, t.TempDir(), nil, slog.Default()); err != nil || u.ImageCleanup == nil || u.ImageCleanupSweep {
		t.Fatalf("no config: store attached, sweep off: %v %v %v", err, u.ImageCleanup, u.ImageCleanupSweep)
	}
	u = &updater.Updater{}
	cfg.Cleanup.Images = true
	err := attachImageCleanup(&updater.Updater{}, "", cfg, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "--data-dir") {
		t.Fatalf("enabled without a data dir must be a clear startup error, got %v", err)
	}
	if err := attachImageCleanup(u, t.TempDir(), cfg, slog.Default()); err != nil || u.ImageCleanup == nil || !u.ImageCleanupSweep {
		t.Fatalf("enabled with a data dir: %v %v", err, u.ImageCleanup)
	}
}

func TestNewApplyUpdater_ImageCleanup(t *testing.T) {
	cfg := config.Defaults()
	cfg.Cleanup.Images = true
	if _, err := newApplyUpdater(&docker.Client{}, nil, cfg, "", 120*time.Second, false, slog.Default()); err == nil {
		t.Error("cleanup.images with --apply and no data dir must fail startup")
	}
	u, err := newApplyUpdater(&docker.Client{}, nil, cfg, t.TempDir(), 120*time.Second, false, slog.Default())
	if err != nil || u.ImageCleanup == nil {
		t.Fatalf("with a data dir: %v %v", err, u)
	}
	cfg.Cleanup.Images = false
	u, err = newApplyUpdater(&docker.Client{}, nil, cfg, "", 120*time.Second, false, slog.Default())
	if err != nil || u.ImageCleanup != nil {
		t.Fatalf("disabled, no data dir: %v %v", err, u)
	}
	u, err = newApplyUpdater(&docker.Client{}, nil, cfg, t.TempDir(), 120*time.Second, false, slog.Default())
	if err != nil || u.ImageCleanup == nil || u.ImageCleanupSweep {
		t.Fatalf("disabled with a data dir must still record (no sweep): %v %v", err, u)
	}
}

func imgHex(c string) string { return "sha256:" + hex64(c) }

// cleanupCycle runs a real scan cycle (no container needs an update, so no
// apply happens and nothing needs pinning) over an updater whose store holds
// a superseded image and its newer rollback image.
func cleanupCycle(t *testing.T, mutate func(*scanCycleConfig)) (*stubUpdaterDocker, *updater.ImageCleanupStore) {
	t.Helper()
	stub := &stubUpdaterDocker{containers: map[string]*docker.ContainerInspect{}}
	store := updater.NewImageCleanupStore(t.TempDir())
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for i, id := range []string{imgHex("a"), imgHex("b")} {
		if err := store.Put(updater.SupersededImage{Container: "app", ImageID: id, SupersededAt: base.Add(time.Duration(i) * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	u := &updater.Updater{Docker: stub, ImageCleanup: store, ImageCleanupSweep: true}
	scn := &scanner.Scanner{Docker: &hookDocker{}, Registry: &fakeRegistry{}, Classifier: classifier.New(classifier.DefaultConfig()), Config: config.Defaults()}
	cfg := scanCycleConfig{Scanner: scn, Updater: u, Apply: true, Now: func() time.Time { return base.Add(24 * time.Hour) }, Logger: slog.Default()}
	mutate(&cfg)
	if _, err := runScanCycle(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	return stub, store
}

// A normal apply cycle sweeps: the superseded image goes, the rollback image
// stays.
func TestRunScanCycle_SweepsSupersededImages(t *testing.T) {
	stub, store := cleanupCycle(t, func(*scanCycleConfig) {})
	if len(stub.removedImages) != 1 || stub.removedImages[0] != imgHex("a") {
		t.Fatalf("removed = %v, want only the superseded image", stub.removedImages)
	}
	if l, _ := store.List(); len(l) != 1 || l[0].ImageID != imgHex("b") {
		t.Errorf("records = %v", l)
	}
}

// Dry-run, no --apply, a per-image trigger and a closed maintenance window
// never sweep.
func TestRunScanCycle_ImageCleanupGate(t *testing.T) {
	closed, err := scheduler.ParseWindow("00:00", "00:01", []string{"mon"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*scanCycleConfig){
		"dry-run":        func(c *scanCycleConfig) { c.DryRun = true },
		"no apply":       func(c *scanCycleConfig) { c.Apply = false },
		"per-image":      func(c *scanCycleConfig) { c.ApplyOnly = func(scanner.Result) bool { return true } },
		"outside window": func(c *scanCycleConfig) { c.MaintenanceWindows = []scheduler.Window{closed} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			stub, store := cleanupCycle(t, mut)
			if len(stub.removedImages) != 0 {
				t.Fatalf("removed %v", stub.removedImages)
			}
			if l, _ := store.List(); len(l) != 2 {
				t.Errorf("records = %v", l)
			}
		})
	}
}

// With cleanup.images false (no sweep flag) a cycle removes nothing and
// leaves every record.
func TestRunScanCycle_NoSweepWhenCleanupImagesOff(t *testing.T) {
	stub, store := cleanupCycle(t, func(c *scanCycleConfig) { c.Updater.ImageCleanupSweep = false })
	if len(stub.removedImages) != 0 {
		t.Fatalf("removed %v with cleanup.images off", stub.removedImages)
	}
	if l, _ := store.List(); len(l) != 2 {
		t.Errorf("records = %v", l)
	}
}

// A container whose update did not apply this cycle keeps its records.
func TestCleanupSupersededImages_SkipsFailedApplies(t *testing.T) {
	stub := &stubUpdaterDocker{containers: map[string]*docker.ContainerInspect{}}
	store := updater.NewImageCleanupStore(t.TempDir())
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for i, id := range []string{imgHex("a"), imgHex("b")} {
		_ = store.Put(updater.SupersededImage{Container: "app", ImageID: id, SupersededAt: base.Add(time.Duration(i) * time.Hour)})
	}
	u := &updater.Updater{Docker: stub, ImageCleanup: store, ImageCleanupSweep: true}
	res := scanCycleResult{Applies: map[string]applyOutcome{"app": {RolledBack: true}}}
	cleanupSupersededImages(context.Background(), scanCycleConfig{Apply: true, Updater: u}, res, slog.Default())
	if len(stub.removedImages) != 0 {
		t.Fatalf("removed %v for a container whose update did not apply", stub.removedImages)
	}
	// No store: no-op.
	cleanupSupersededImages(context.Background(), scanCycleConfig{Apply: true, Updater: &updater.Updater{}}, res, slog.Default())
}

func TestNoteImageCleanupNeedsApply(t *testing.T) {
	var buf strings.Builder
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := config.Defaults()
	noteImageCleanupNeedsApply(cfg, false, logger)
	cfg.Cleanup.Images = true
	noteImageCleanupNeedsApply(cfg, true, logger)
	noteImageCleanupNeedsApply(nil, false, logger)
	if buf.Len() != 0 {
		t.Fatalf("logged when it should not: %s", buf.String())
	}
	noteImageCleanupNeedsApply(cfg, false, logger)
	if !strings.Contains(buf.String(), "level=INFO") || !strings.Contains(buf.String(), "not --apply") {
		t.Errorf("log = %q", buf.String())
	}
}

// sweepFixture is a store with a superseded image and its newer rollback
// image, and a cycle config that would sweep the older one.
func sweepFixture(t *testing.T) (*stubUpdaterDocker, scanCycleConfig) {
	t.Helper()
	stub := &stubUpdaterDocker{containers: map[string]*docker.ContainerInspect{}}
	store := updater.NewImageCleanupStore(t.TempDir())
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for i, id := range []string{imgHex("a"), imgHex("b")} {
		if err := store.Put(updater.SupersededImage{Container: "app", ImageID: id, SupersededAt: base.Add(time.Duration(i) * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	u := &updater.Updater{Docker: stub, ImageCleanup: store, ImageCleanupSweep: true}
	return stub, scanCycleConfig{Apply: true, Updater: u}
}

// A cancelled parent (shutdown) means no sweep at all.
func TestCleanupSupersededImages_CancelledParentNoSweep(t *testing.T) {
	stub, cfg := sweepFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cleanupSupersededImages(ctx, cfg, scanCycleResult{}, slog.Default())
	if len(stub.removedImages) != 0 {
		t.Fatalf("swept after shutdown: %v", stub.removedImages)
	}
}

// A parent past its deadline (POST /scans budget used up) still sweeps.
func TestCleanupSupersededImages_ExpiredDeadlineStillSweeps(t *testing.T) {
	stub, cfg := sweepFixture(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	cleanupSupersededImages(ctx, cfg, scanCycleResult{}, slog.Default())
	if len(stub.removedImages) != 1 || stub.removedImages[0] != imgHex("a") {
		t.Fatalf("removed = %v, want the superseded image", stub.removedImages)
	}
}
