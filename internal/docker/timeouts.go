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

	// engineDefaultStopGrace is the grace period the engine uses for a
	// container with no StopTimeout of its own.
	engineDefaultStopGrace = 10 * time.Second
	// unknownStopGrace is assumed when the container's grace period cannot
	// be read, or it asks to wait forever (a negative StopTimeout). It is
	// long so a slow, legitimate stop is not cut short, but bounded so an
	// unattended update cannot hang on a stop for good.
	unknownStopGrace = 10 * time.Minute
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
// engine will wait before it kills the container, plus a margin. An
// explicit timeoutSec overrides the container's own StopTimeout on the
// engine side, so it does here too.
func (c *Client) stopDeadline(ctx context.Context, id string, timeoutSec int) time.Duration {
	if timeoutSec > 0 {
		return time.Duration(timeoutSec)*time.Second + c.stopMargin()
	}
	return c.containerStopGrace(ctx, id) + c.stopMargin()
}

// containerStopGrace reads the grace period the engine will use for id
// when no stop timeout is passed: the container's StopTimeout (compose
// stop_grace_period), else the engine default.
func (c *Client) containerStopGrace(ctx context.Context, id string) time.Duration {
	insp, err := c.InspectContainer(ctx, id)
	if err != nil {
		return unknownStopGrace
	}
	if insp == nil {
		// Gone: the stop itself reports that.
		return engineDefaultStopGrace
	}
	var cfg struct {
		StopTimeout *int `json:"StopTimeout"`
	}
	if len(insp.Config) > 0 {
		if err := json.Unmarshal(insp.Config, &cfg); err != nil {
			return unknownStopGrace
		}
	}
	switch {
	case cfg.StopTimeout == nil:
		return engineDefaultStopGrace
	case *cfg.StopTimeout < 0:
		return unknownStopGrace
	default:
		return time.Duration(*cfg.StopTimeout) * time.Second
	}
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
