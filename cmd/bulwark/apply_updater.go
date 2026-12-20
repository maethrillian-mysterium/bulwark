package main

import (
	"log/slog"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// loadMountTable is a test seam over detect.LoadMountTable.
//
// Tests that swap it must not use t.Parallel.
var loadMountTable = detect.LoadMountTable

// newApplyUpdater builds the updater for every --apply path (bulwark run and
// bulwark scan), so the two cannot drift apart. It loads the host mount
// table that bulwark.snapshot.auto needs: without it every auto-snapshot
// container is held. A load failure is logged and leaves the table nil,
// which holds those containers (fail closed) rather than failing startup
// for hosts that never use auto-snapshots. The table is reloaded on each
// inference, so loading it once here is cheap.
func newApplyUpdater(dc *docker.Client, snap snapshot.Backend, loaded *config.Config, dataDir string, healthTimeout time.Duration, healthFlagSet bool, logger *slog.Logger) (*updater.Updater, error) {
	mt, err := loadMountTable()
	if err != nil {
		logger.Warn("load host mount table failed; containers asking for bulwark.snapshot.auto will be held", "err", err)
	}
	u := &updater.Updater{
		Docker:        dc,
		Snapshots:     snap,
		Hooks:         hooks.ExecRunner{HooksRoot: hooksRoot(loaded)},
		Logger:        logger,
		HealthTimeout: healthTimeout,
		MountTable:    mt,
	}
	hs, err := resolveHealth(loaded, healthTimeout, healthFlagSet)
	if err != nil {
		return nil, err
	}
	hs.applyTo(u)
	// Snapshot retention is wired here, in the one constructor used by both
	// `run` and `scan --apply`, so neither path can forget it.
	if err := attachRetention(u, dataDir, loaded, logger); err != nil {
		return nil, err
	}
	if err := attachImageCleanup(u, dataDir, loaded, logger); err != nil {
		return nil, err
	}
	return u, nil
}
