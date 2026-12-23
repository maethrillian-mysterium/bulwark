package main

import (
	"context"
	"log/slog"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// attachRetention enables snapshot retention (snapshots.retention) on an
// --apply updater: the pre-update snapshot of a successful update is
// recorded under dataDir and destroyed by a later successful cycle, instead
// of at once. Without a data dir there is nowhere to record it, so the
// snapshot keeps being destroyed immediately (logged per update).
func attachRetention(u *updater.Updater, dataDir string, loaded *config.Config, logger *slog.Logger) error {
	if u == nil || dataDir == "" {
		return nil
	}
	if loaded == nil {
		// No --config file: the dashboard can still configure a snapshot
		// backend, so retention runs with the built-in default.
		loaded = config.Defaults()
	}
	ret, err := loaded.SnapshotRetention()
	if err != nil {
		return err
	}
	u.Retention = updater.NewRetentionStore(dataDir)
	u.SnapshotRetention = ret
	logger.Info("snapshot retention enabled", "retention", ret.String(), "data_dir", dataDir)
	return nil
}

// pruneRetainedSnapshots runs after a scan cycle that completed without
// error (runScanCycle returns early on a scan error) and destroys the
// retained snapshots the policy has released. A container whose update did
// not apply this cycle (rolled back or failed) keeps its earlier record
// only through this cycle: that snapshot may still be its last good state
// while the update is in doubt. Once a later cycle succeeds and the
// retention has elapsed, the record is destroyed like any other. Failures
// are logged and retried next cycle; they never fail the scan.
func pruneRetainedSnapshots(ctx context.Context, cfg scanCycleConfig, res scanCycleResult, logger *slog.Logger) {
	if !cfg.Apply || cfg.DryRun || cfg.Updater == nil || cfg.Updater.Retention == nil {
		return
	}
	if res.ApplyGated || res.OutsideWindow {
		return // outside the maintenance window (even an urgent-only apply) never prunes
	}
	if cfg.ApplyOnly != nil {
		return // a per-image trigger applies only part of the fleet: keep snapshots until a full cycle
	}
	skip := map[string]bool{}
	for name, o := range res.Applies {
		if !o.Success && !o.StackSkipped && !o.Blocked {
			skip[name] = true
		}
	}
	if err := cfg.Updater.PruneRetainedSnapshotsSkipping(ctx, res.StartedAt, skip); err != nil {
		logger.Warn("pruning retained snapshots failed; will retry next cycle", "err", err)
	}
}
