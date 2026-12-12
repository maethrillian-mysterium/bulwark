package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

// Per-operation deadlines. The Docker client has no blanket HTTP timeout:
// a single 30s cap cut every stop of a container with a long grace period
// (databases commonly ask for 60-120s) and every pull of a large image, and
// it also capped the recovery steps the updater runs on their own, longer
// contexts. Each call now bounds itself; the caller's context still wins
// when its deadline is earlier.
const (
	// DefaultReadTimeout bounds ping, list and inspect calls.
	DefaultReadTimeout = 30 * time.Second
	// DefaultWriteTimeout bounds create, start, rename and remove. These
	// return once the daemon has done the work, which on a busy host with
	// slow storage (a forced remove on ZFS) can take longer than a read.
	DefaultWriteTimeout = 2 * time.Minute
	// DefaultStopMargin is added to a stop's grace period: the daemon
	// answers only after the container exits or is killed at the end of
	// the grace period, and the kill itself takes a moment.
	DefaultStopMargin = 30 * time.Second
	// DefaultPullIdleTimeout fails a pull whose progress stream goes quiet
	// for this long. The engine reports progress while it downloads and
	// extracts, so silence this long means a stalled registry or daemon.
	// There is no overall pull deadline: a large image on a slow link may
	// legitimately take a long time.
	DefaultPullIdleTimeout = 3 * time.Minute

	// engineDefaultStopGraceSec is the grace period, in seconds, the
	// engine uses for a container with no StopTimeout of its own.
	engineDefaultStopGraceSec = 10
	// MaxStopGrace is assumed when the container's grace period cannot
	// be read, or it asks to wait forever (a negative StopTimeout). It is
	// long so a slow, legitimate stop is not cut short, but bounded so an
	// unattended update cannot hang on a stop for good.
	MaxStopGrace = 10 * time.Minute
)

// ErrPullStalled reports a pull whose progress stream went quiet for
// longer than the pull idle timeout.
var ErrPullStalled = errors.New("docker: pull stalled: no progress from the daemon")

func (c *Client) readTimeout() time.Duration {
	if c.ReadTimeout > 0 {
		return c.ReadTimeout
	}
	return DefaultReadTimeout
}

func (c *Client) writeTimeout() time.Duration {
	if c.WriteTimeout > 0 {
		return c.WriteTimeout
	}
	return DefaultWriteTimeout
}

func (c *Client) stopMargin() time.Duration {
	if c.StopMargin > 0 {
		return c.StopMargin
	}
	return DefaultStopMargin
}

func (c *Client) pullIdleTimeout() time.Duration {
	if c.PullIdleTimeout > 0 {
		return c.PullIdleTimeout
	}
	return DefaultPullIdleTimeout
}

// stopDeadline is how long a stop call may take: the grace period the
// engine will wait before it kills the container, plus a margin.
func (c *Client) stopDeadline(ctx context.Context, id string, timeoutSec int) time.Duration {
	if timeoutSec > 0 {
		return StopGrace(nil, timeoutSec) + c.stopMargin()
	}
	insp, err := c.InspectContainer(ctx, id)
	switch {
	case err != nil:
		return MaxStopGrace + c.stopMargin()
	case insp == nil:
		// Gone: the stop itself reports that.
		return StopGrace(nil, 0) + c.stopMargin()
	default:
		return StopGrace(insp.Config, 0) + c.stopMargin()
	}
}

// stopGraceUnit is one second of StopTimeout; tests shrink it.
var stopGraceUnit = time.Second

// StopGrace is how long the engine waits for a container to exit on stop
// before it kills it. An explicit timeoutSec (the stop call's t) overrides
// the container's own StopTimeout (compose stop_grace_period), which
// overrides the engine default of 10s. A config that cannot be read, a
// StopTimeout that asks to wait forever (negative) and an absurdly large
// one are all bounded at 10 minutes, so an unattended update cannot hang
// on a stop for good.
func StopGrace(config json.RawMessage, timeoutSec int) time.Duration {
	if timeoutSec > 0 {
		return graceSeconds(timeoutSec)
	}
	var cfg struct {
		StopTimeout *int `json:"StopTimeout"`
	}
	if len(config) > 0 {
		if err := json.Unmarshal(config, &cfg); err != nil {
			return MaxStopGrace
		}
	}
	switch {
	case cfg.StopTimeout == nil:
		return graceSeconds(engineDefaultStopGraceSec)
	case *cfg.StopTimeout < 0:
		return MaxStopGrace
	default:
		return graceSeconds(*cfg.StopTimeout)
	}
}

// graceSeconds converts n seconds of grace, clamped to MaxStopGrace
// (which also keeps the multiplication from overflowing).
func graceSeconds(n int) time.Duration {
	if int64(n) > int64(MaxStopGrace/stopGraceUnit) {
		return MaxStopGrace
	}
	return time.Duration(n) * stopGraceUnit
}

// idleWatchdog cancels a call when no data has arrived for its timeout.
// Every read that returns data pushes the deadline back.
type idleWatchdog struct {
	timeout time.Duration
	mu      sync.Mutex
	timer   *time.Timer
}

func newIdleWatchdog(timeout time.Duration, onIdle func()) *idleWatchdog {
	w := &idleWatchdog{timeout: timeout}
	w.timer = time.AfterFunc(timeout, onIdle)
	return w
}

func (w *idleWatchdog) kick() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer.Stop() {
		w.timer.Reset(w.timeout)
	}
}

func (w *idleWatchdog) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.timer.Stop()
}

// idleReader kicks its watchdog on every read that returns data.
type idleReader struct {
	r io.Reader
	w *idleWatchdog
}

func (r idleReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.w.kick()
	}
	return n, err
}
