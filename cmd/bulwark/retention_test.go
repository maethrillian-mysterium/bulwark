package main

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/config"
	"github.com/ranklancer/bulwark/internal/snapshot"
	"github.com/ranklancer/bulwark/internal/updater"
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
