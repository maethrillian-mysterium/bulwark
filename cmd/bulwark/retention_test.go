package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

type destroyRecorder struct {
	destroyed []string
}

func (d *destroyRecorder) Name() string                   { return "rec" }
func (d *destroyRecorder) Available(context.Context) bool { return true }
func (d *destroyRecorder) Snapshot(context.Context, string, string) (string, error) {
	return "", nil
}
func (d *destroyRecorder) Restore(context.Context, string) error { return nil }
func (d *destroyRecorder) Destroy(_ context.Context, id string) error {
	d.destroyed = append(d.destroyed, id)
	return nil
}
func (d *destroyRecorder) List(context.Context, string) ([]snapshot.Snapshot, error) { return nil, nil }

func TestAttachRetention(t *testing.T) {
	cfg := config.Defaults()
	cfg.Snapshots.Retention = "36h"
	u := &updater.Updater{}
	if err := attachRetention(u, "", cfg, slog.Default()); err != nil || u.Retention != nil {
		t.Fatalf("no data dir must leave retention off: %v %v", err, u.Retention)
	}
	if err := attachRetention(u, t.TempDir(), cfg, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if u.Retention == nil || u.SnapshotRetention != 36*time.Hour {
		t.Errorf("retention=%v window=%v", u.Retention, u.SnapshotRetention)
	}
	cfg.Snapshots.Retention = "-1h"
	if err := attachRetention(&updater.Updater{}, t.TempDir(), cfg, slog.Default()); err == nil {
		t.Error("negative retention accepted")
	}
}

// A successful cycle prunes released snapshots; a container whose update
// rolled back keeps its record; a dry run or non-apply cycle never prunes.
func TestPruneRetainedSnapshots_CycleRules(t *testing.T) {
	t0 := time.Now().Add(-48 * time.Hour)
	rec := &destroyRecorder{}
	store := updater.NewRetentionStore(t.TempDir())
	for _, c := range []string{"ok", "rolledback", "failed"} {
		if err := store.Put(updater.RetainedSnapshot{Container: c, SnapshotID: "snap-" + c, Backend: "rec", RetainedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	u := &updater.Updater{Snapshots: rec, Retention: store, SnapshotRetention: time.Hour}
	res := scanCycleResult{StartedAt: time.Now(), Applies: map[string]applyOutcome{
		"ok":         {Success: true},
		"rolledback": {RolledBack: true},
		"failed":     {Err: context.Canceled},
		"held":       {Blocked: true},
	}}

	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: false, Updater: u}, res, slog.Default())
	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: true, DryRun: true, Updater: u}, res, slog.Default())
	if len(rec.destroyed) != 0 {
		t.Fatalf("pruned without a real apply cycle: %v", rec.destroyed)
	}
	// Apply phase gated by the maintenance window: nothing is pruned.
	gated := res
	gated.ApplyGated = true
	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: true, Updater: u}, gated, slog.Default())
	if len(rec.destroyed) != 0 {
		t.Fatalf("pruned in a window-gated cycle: %v", rec.destroyed)
	}
	// Outside the window with an urgent-only apply: still no prune.
	outside := res
	outside.OutsideWindow = true
	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: true, Updater: u}, outside, slog.Default())
	if len(rec.destroyed) != 0 {
		t.Fatalf("pruned in an outside-window cycle: %v", rec.destroyed)
	}
	// A per-image trigger (ApplyOnly) applies part of the fleet: no prune.
	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: true, Updater: u, ApplyOnly: func(scanner.Result) bool { return true }}, res, slog.Default())
	if len(rec.destroyed) != 0 {
		t.Fatalf("pruned in a per-image cycle: %v", rec.destroyed)
	}
	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: true, Updater: u}, res, slog.Default())
	if len(rec.destroyed) != 1 || rec.destroyed[0] != "snap-ok" {
		t.Fatalf("destroyed = %v, want only snap-ok", rec.destroyed)
	}
	if recs, _ := store.List(); len(recs) != 2 {
		t.Errorf("records left = %v, want the rolledback and failed ones", recs)
	}
	// No store: no-op, no panic.
	pruneRetainedSnapshots(context.Background(), scanCycleConfig{Apply: true, Updater: &updater.Updater{}}, res, slog.Default())
}

// hookDocker is a scanner DockerLister whose listing runs a hook (to model
// work done mid-cycle) and can fail (a scan error).
type hookDocker struct {
	fakeDocker
	hook func()
	err  error
}

func (h *hookDocker) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	if h.hook != nil {
		h.hook()
	}
	if h.err != nil {
		return nil, h.err
	}
	return h.fakeDocker.ListContainers(ctx, all)
}

// cycleFixture runs runScanCycle with an apply-enabled updater (real
// RetentionStore + recording backend) and an old retained record.
func cycleFixture(t *testing.T, dock *hookDocker, retention time.Duration, cycleNow time.Time) (*destroyRecorder, *updater.RetentionStore, error) {
	t.Helper()
	rec := &destroyRecorder{}
	store := updater.NewRetentionStore(t.TempDir())
	if err := store.Put(updater.RetainedSnapshot{Container: "old", SnapshotID: "snap-old", Backend: "rec", RetainedAt: cycleNow.Add(-48 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	u := &updater.Updater{Snapshots: rec, Retention: store, SnapshotRetention: retention, Now: func() time.Time { return cycleNow }}
	cfgc := config.Defaults()
	scn := &scanner.Scanner{Docker: dock, Registry: &fakeRegistry{}, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfgc}
	_, err := runScanCycle(context.Background(), scanCycleConfig{
		Scanner: scn, Updater: u, Apply: true, Now: func() time.Time { return cycleNow }, Logger: slog.Default(),
	})
	return rec, store, err
}

// (a) A successful apply cycle destroys an earlier record past retention.
func TestRunScanCycle_PrunesReleasedRecord(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	rec, store, err := cycleFixture(t, &hookDocker{}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.destroyed) != 1 || rec.destroyed[0] != "snap-old" {
		t.Fatalf("destroyed = %v, want snap-old", rec.destroyed)
	}
	if recs, _ := store.List(); len(recs) != 0 {
		t.Errorf("record not removed: %v", recs)
	}
}

// (b) A cycle whose scan errors never prunes.
func TestRunScanCycle_ScanErrorKeepsRecord(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	rec, store, err := cycleFixture(t, &hookDocker{err: errors.New("docker down")}, time.Hour, now)
	if err == nil {
		t.Fatal("want the scan error")
	}
	if len(rec.destroyed) != 0 {
		t.Fatalf("destroyed %v after a failed scan", rec.destroyed)
	}
	if recs, _ := store.List(); len(recs) != 1 {
		t.Errorf("record dropped: %v", recs)
	}
}

// (c) A record created during the current cycle is kept even with zero
// retention.
func TestRunScanCycle_KeepsRecordCreatedThisCycle(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	var store *updater.RetentionStore
	dock := &hookDocker{}
	dock.hook = func() {
		_ = store.Put(updater.RetainedSnapshot{Container: "new", SnapshotID: "snap-new", Backend: "rec", RetainedAt: now})
	}
	rec := &destroyRecorder{}
	store = updater.NewRetentionStore(t.TempDir())
	u := &updater.Updater{Snapshots: rec, Retention: store, SnapshotRetention: 0, Now: func() time.Time { return now.Add(time.Minute) }}
	cfgc := config.Defaults()
	scn := &scanner.Scanner{Docker: dock, Registry: &fakeRegistry{}, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfgc}
	if _, err := runScanCycle(context.Background(), scanCycleConfig{Scanner: scn, Updater: u, Apply: true, Now: func() time.Time { return now }, Logger: slog.Default()}); err != nil {
		t.Fatal(err)
	}
	if len(rec.destroyed) != 0 {
		t.Fatalf("destroyed the current cycle's record: %v", rec.destroyed)
	}
	if recs, _ := store.List(); len(recs) != 1 {
		t.Errorf("records = %v", recs)
	}
}

// The constructor shared by `run` and `scan --apply` attaches the retention
// store when --data-dir is set, and only then.
func TestNewApplyUpdater_AttachesRetention(t *testing.T) {
	cfg := config.Defaults()
	cfg.Snapshots.Retention = "12h"
	withDir, err := newApplyUpdater(&docker.Client{}, nil, cfg, t.TempDir(), 120*time.Second, false, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if withDir.Retention == nil || withDir.SnapshotRetention != 12*time.Hour {
		t.Errorf("data dir set: Retention=%v window=%v", withDir.Retention, withDir.SnapshotRetention)
	}
	noDir, err := newApplyUpdater(&docker.Client{}, nil, cfg, "", 120*time.Second, false, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if noDir.Retention != nil {
		t.Error("retention attached without a data dir")
	}
	// No --config file (dashboard-only setup): retention still runs, with
	// the default.
	noCfg, err := newApplyUpdater(&docker.Client{}, nil, nil, t.TempDir(), 120*time.Second, false, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if noCfg.Retention == nil || noCfg.SnapshotRetention != 24*time.Hour {
		t.Errorf("no config: Retention=%v window=%v", noCfg.Retention, noCfg.SnapshotRetention)
	}
}
