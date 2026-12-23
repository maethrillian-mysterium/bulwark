package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// attachImageCleanup attaches the image-cleanup store to an --apply updater
// whenever there is a data dir, whatever cleanup.images says: superseded
// images and the pins behind kept snapshots are ALWAYS recorded, so turning
// the option on later finds complete records. Only the sweep is gated, by
// cleanup.images (Updater.ImageCleanupSweep). When cleanup.images is true
// there must be a data dir, so a missing one is a startup error rather than
// a silently inert option.
func attachImageCleanup(u *updater.Updater, dataDir string, loaded *config.Config, logger *slog.Logger) error {
	if u == nil {
		return nil
	}
	if loaded == nil {
		loaded = config.Defaults()
	}
	if dataDir == "" {
		if loaded.Cleanup.Images {
			return errors.New("cleanup.images is enabled but --data-dir is not set: bulwark needs a data dir to record the images it supersedes (set --data-dir or disable cleanup.images)")
		}
		return nil
	}
	u.ImageCleanup = updater.NewImageCleanupStore(dataDir)
	u.ImageCleanupSweep = loaded.Cleanup.Images
	if loaded.Cleanup.Images {
		logger.Info("old image cleanup enabled", "data_dir", dataDir)
	}
	return nil
}

// noteImageCleanupNeedsApply logs once at startup when cleanup.images is on
// but this run does not apply updates: the option only acts under --apply.
func noteImageCleanupNeedsApply(loaded *config.Config, apply bool, logger *slog.Logger) {
	if apply || loaded == nil || !loaded.Cleanup.Images {
		return
	}
	logger.Info("cleanup.images is enabled but this run is not --apply; no images will be recorded or removed")
}

// sweepTimeout bounds one sweep including its wait for the apply lock.
const sweepTimeout = 10 * time.Minute

// cleanupSupersededImages runs after pruneRetainedSnapshots, under the same
// gate: only a real apply cycle that ran inside the maintenance window and
// covered the whole fleet. It runs after the prune on purpose, so a snapshot
// pruned this cycle releases its image in the same cycle. Failures are
// logged and never fail the scan. Without cleanup.images (ImageCleanupSweep)
// nothing is swept; records are still written.
func cleanupSupersededImages(ctx context.Context, cfg scanCycleConfig, res scanCycleResult, logger *slog.Logger) {
	if !cfg.Apply || cfg.DryRun || cfg.Updater == nil || cfg.Updater.ImageCleanup == nil || !cfg.Updater.ImageCleanupSweep {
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
	// A shutdown (cancel) means no sweep. A parent deadline alone must not
	// stop it: POST /scans carries a 5-minute one that a long apply cycle
	// can have used up. The sweep gets its own budget (its removal budget
	// plus a margin for waiting on the apply lock), detached from the
	// parent's deadline but still cancelled when the parent is cancelled.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sweepTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		if errors.Is(ctx.Err(), context.Canceled) {
			cancel()
		}
	})
	defer stop()
	if _, err := cfg.Updater.CleanupSupersededImages(sctx, skip); err != nil {
		logger.Warn("old image cleanup failed; will retry next cycle", "err", err)
	}
}
