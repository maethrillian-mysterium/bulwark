package updater

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/docker"
)

// crashLoop makes every inspect of the NEW container show a restart-policy
// crash loop: Running flickers true and RestartCount climbs.
func crashLoop(health docker.HealthStatus) func(string, int, *docker.ContainerInspect) {
	return func(id string, n int, c *docker.ContainerInspect) {
		if !strings.HasPrefix(id, "new-") {
			return
		}
		c.Health = health
		c.Running = true
		c.RestartCount = n
	}
}

// A no-HEALTHCHECK container that crash-loops under a restart policy keeps
// reporting Running; the update must fail health and roll back.
func TestApply_CrashLoopNoHealthcheckRollsBack(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"old-id": sampleInspect("old-id", "app", "ghcr.io/owner/app:1.0"),
	}}
	fd.inspectMutate = crashLoop(docker.HealthNone)
	u := &Updater{
		Docker: fd, StartupGrace: time.Millisecond, StabilityWindow: 200 * time.Millisecond,
		HealthInterval: time.Millisecond, HealthTimeout: time.Second,
	}
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRolledBack)
	if res.Err == nil || !strings.Contains(res.Err.Error(), "restarted during health wait (restart count 0 -> 1)") {
		t.Fatalf("err = %v, want the restart reason", res.Err)
	}
}

// A container WITH a HEALTHCHECK that restarts fails fast, not at the timeout.
func TestWaitForHealthy_HealthcheckRestartFailsFast(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"new-x": {ID: "new-x", Running: true}}}
	fd.inspectMutate = crashLoop(docker.HealthStarting)
	u := &Updater{Docker: fd, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond, HealthTimeout: time.Hour}
	start := time.Now()
	healthy, _, err := u.waitForHealthy(context.Background(), "new-x", 0)
	if healthy || err == nil || !strings.Contains(err.Error(), "restarted during health wait") {
		t.Fatalf("healthy=%v err=%v, want restart failure", healthy, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %s: must fail fast", time.Since(start))
	}
}

func TestWaitForHealthy_RestartSignals(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		name string
		mut  func(n int, c *docker.ContainerInspect)
		want string
	}{
		{"restarting flag", func(n int, c *docker.ContainerInspect) { c.Restarting = n >= 1 }, "restarting"},
		{"started-at changed", func(n int, c *docker.ContainerInspect) { c.StartedAt = t0.Add(time.Duration(n) * time.Second) }, "start time changed"},
		{"stopped after running", func(n int, c *docker.ContainerInspect) { c.Running = n < 1 }, "stopped running"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true}}}
			fd.inspectMutate = func(_ string, n int, c *docker.ContainerInspect) { tc.mut(n, c) }
			u := &Updater{Docker: fd, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond, StabilityWindow: time.Hour, HealthTimeout: time.Hour}
			healthy, _, err := u.waitForHealthy(context.Background(), "x", 0)
			if healthy || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("healthy=%v err=%v, want %q", healthy, err, tc.want)
			}
		})
	}
}

// A steadily Running container is not accepted before the stability window
// has elapsed, and is accepted after it.
func TestWaitForHealthy_StabilityWindowHoldsAcceptance(t *testing.T) {
	const window = 150 * time.Millisecond
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true}}}
	u := &Updater{
		Docker: fd, HealthInterval: 5 * time.Millisecond, StartupGrace: time.Millisecond,
		StabilityWindow: window, HealthTimeout: 20 * time.Second,
	}
	start := time.Now()
	healthy, status, err := u.waitForHealthy(context.Background(), "x", 0)
	took := time.Since(start)
	if err != nil || !healthy || status != docker.HealthNone {
		t.Fatalf("healthy=%v status=%v err=%v", healthy, status, err)
	}
	if took < window {
		t.Errorf("accepted after %s, before the %s window", took, window)
	}
}

// A timeout too short for the window clamps the window instead of failing
// the wait: the container is accepted after about timeout-2*interval, well
// before the configured window, and a WARN says so (asserted via the log).
func TestWaitForHealthy_ClampedWindowIsUsed(t *testing.T) {
	const window = 5 * time.Second
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true}}}
	var logs bytes.Buffer
	u := &Updater{
		Docker: fd, HealthInterval: 5 * time.Millisecond, StartupGrace: time.Millisecond,
		StabilityWindow: window, HealthTimeout: 120 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	start := time.Now()
	healthy, _, err := u.waitForHealthy(context.Background(), "x", 0)
	took := time.Since(start)
	if err != nil || !healthy {
		t.Fatalf("clamped window must still accept: healthy=%v err=%v", healthy, err)
	}
	if took < 100*time.Millisecond || took >= window {
		t.Errorf("accepted after %s, want about timeout-2*interval (110ms), far below the %s window", took, window)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "effective_window=110ms") {
		t.Errorf("want one clamp WARN naming the effective window, got %q", logs.String())
	}
	if n := strings.Count(logs.String(), "stability_window"); n != 1 {
		t.Errorf("clamp warning logged %d times, want once", n)
	}
}

// The window is measured from the first Running poll, so a container that
// is still starting (not Running) does not start the clock.
func TestWaitForHealthy_WindowStartsAtFirstRunningPoll(t *testing.T) {
	const window = 100 * time.Millisecond
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"x": {ID: "x"}}}
	fd.inspectMutate = func(_ string, n int, c *docker.ContainerInspect) { c.Running = n >= 10 }
	u := &Updater{Docker: fd, HealthInterval: 5 * time.Millisecond, StartupGrace: time.Millisecond, StabilityWindow: window, HealthTimeout: 20 * time.Second}
	start := time.Now()
	healthy, _, err := u.waitForHealthy(context.Background(), "x", 0)
	if err != nil || !healthy {
		t.Fatalf("healthy=%v err=%v", healthy, err)
	}
	if took := time.Since(start); took < 40*time.Millisecond+window {
		t.Errorf("accepted after %s: window must run from the first Running poll", took)
	}
}
