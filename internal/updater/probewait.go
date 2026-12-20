package updater

import (
	"log/slog"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// maxFirstProbeExtension caps how far a health wait is stretched to cover a
// container's first HEALTHCHECK probe. It matches docker.MaxStopGrace: a
// hostile or mistaken HEALTHCHECK (interval of hours) must not make bulwark
// wait unbounded with the parent down. A first probe that needs more than the
// cap gets today's behaviour: the configured timeout is not extended.
const maxFirstProbeExtension = docker.MaxStopGrace

// baseHealthTimeout is the health timeout a wait uses before any extension:
// the per-container override when positive, else the daemon-wide value, else
// the default.
func (u *Updater) baseHealthTimeout(override time.Duration) time.Duration {
	timeout := u.HealthTimeout
	if override > 0 {
		timeout = override
	}
	if timeout <= 0 {
		timeout = defaultHealthTimeout
	}
	return timeout
}

// coverFirstProbe returns the per-container timeout override to wait with so
// that the wait outlasts the container's first HEALTHCHECK probe
// (start_period + interval + probe timeout, plus one poll). Without it a
// container whose first probe lands after the timeout is still "starting"
// when the wait expires and fails a health check it never got to run. It is
// the one place every health wait goes through: the primary, the re-pointed
// shared-network dependents and their rollback restarts.
//
// A container without a HEALTHCHECK, a timeout that already suffices, or a
// need above maxFirstProbeExtension returns override unchanged. When the
// timeout is extended, a WARN names the container.
func (u *Updater) coverFirstProbe(name string, insp *docker.ContainerInspect, override time.Duration, logger *slog.Logger) time.Duration {
	need, ok := insp.HealthcheckFirstProbe()
	if !ok {
		return override
	}
	poll := u.HealthInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	need += poll
	base := u.baseHealthTimeout(override)
	if base >= need {
		return override
	}
	if logger == nil {
		logger = u.Logger
	}
	if logger == nil {
		logger = slog.Default()
	}
	if need > maxFirstProbeExtension {
		logger.Warn("updater: the container's first HEALTHCHECK probe can take longer than the cap; not extending the health timeout",
			"container", name, "timeout", base.String(), "first_probe", need.String(), "cap", maxFirstProbeExtension.String())
		return override
	}
	logger.Warn("updater: health timeout is shorter than the container's first HEALTHCHECK probe (start_period + interval + timeout); extending it for this wait",
		"container", name, "configured_timeout", base.String(), "effective_timeout", need.String())
	return need
}
