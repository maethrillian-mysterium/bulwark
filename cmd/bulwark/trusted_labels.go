package main

import (
	"log/slog"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
)

// trustedLabelLookup opens the config store in dataDir and returns its
// trust-label record lookup for a one-shot command (bulwark scan). With no
// data dir, or a store that cannot be opened, it returns nil: no trust label
// is honoured and containers that carry one are held (fail closed).
func trustedLabelLookup(dataDir string, logger *slog.Logger) func(string) map[string]string {
	if dataDir == "" {
		logger.Warn("scan: no --data-dir, so no trust-label record; bulwark.hook.*, bulwark.snapshot.*, bulwark.enable and break-glass labels are ignored and their containers held")
		return nil
	}
	cs, err := configstore.Open(dataDir)
	if err != nil {
		logger.Error("scan: cannot read the trust-label record; trust labels are ignored and their containers held", "err", err)
		return nil
	}
	return cs.TrustedLabels
}

// daemonTrustedLabels re-reads the config store before a scan cycle, so a
// record or revocation made with "bulwark labels" while the daemon runs takes
// effect at the next cycle, and returns its lookup. If the store cannot be
// re-read, the cycle honours no trust label rather than one that may have
// been revoked (fail closed).
func daemonTrustedLabels(cs *configstore.Store, logger *slog.Logger) func(string) map[string]string {
	if cs == nil {
		return nil
	}
	if err := cs.Reload(); err != nil {
		logger.Error("run: cannot re-read the config store; trust labels are ignored this cycle and their containers held", "err", err)
		return nil
	}
	return cs.TrustedLabels
}
