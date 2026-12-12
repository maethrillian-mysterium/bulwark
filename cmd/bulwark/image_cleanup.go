package main

import (
	"context"
	"errors"
	"log/slog"

	"github.com/ranklancer/bulwark/internal/config"
	"github.com/ranklancer/bulwark/internal/updater"
)

// attachImageCleanup enables cleanup.images on an --apply updater: the image
// a successful update superseded is recorded under dataDir and removed by a
// later successful cycle once it is no longer the rollback image. The
// feature is off unless cleanup.images is true; when it is true there must
// be a data dir to record the images in, so a missing one is a startup error
// rather than a silently inert option.
func attachImageCleanup(u *updater.Updater, dataDir string, loaded *config.Config, logger *slog.Logger) error {
	if u == nil {
		return nil
	}
	if loaded == nil {
		loaded = config.Defaults()
	}
	if !loaded.Cleanup.Images {
		return nil
	}
	if dataDir == "" {
		return errors.New("cleanup.images is enabled but --data-dir is not set: bulwark needs a data dir to record the images it supersedes (set --data-dir or disable cleanup.images)")
	}
	u.ImageCleanup = updater.NewImageCleanupStore(dataDir)
	logger.Info("old image cleanup enabled", "data_dir", dataDir)
	return nil
}

// cleanupSupersededImages runs after pruneRetainedSnapshots, under the same
// gate: only a real apply cycle that ran inside the maintenance window and
// covered the whole fleet. It runs after the prune on purpose, so a snapshot
// pruned this cycle releases its image in the same cycle. Failures are
// logged and never fail the scan.
func cleanupSupersededImages(ctx context.Context, cfg scanCycleConfig, res scanCycleResult, logger *slog.Logger) {
	if !cfg.Apply || cfg.DryRun || cfg.Updater == nil || cfg.Updater.ImageCleanup == nil {
		return
	}
	if res.ApplyGated || res.OutsideWindow {
		return
	}
	if cfg.ApplyOnly != nil {
		return
	}
	skip := map[string]bool{}
	for name, o := range res.Applies {
		if !o.Success && !o.StackSkipped && !o.Blocked {
			skip[name] = true
		}
	}
	if _, err := cfg.Updater.CleanupSupersededImages(ctx, skip); err != nil {
		logger.Warn("old image cleanup failed; will retry next cycle", "err", err)
	}
}
