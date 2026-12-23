package updater

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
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
		Docker: fd, HealthInterval: 50 * time.Millisecond, StartupGrace: time.Millisecond,
		StabilityWindow: window, HealthTimeout: 1200 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	start := time.Now()
	healthy, _, err := u.waitForHealthy(context.Background(), "x", 0)
	took := time.Since(start)
	if err != nil || !healthy {
		t.Fatalf("clamped window must still accept: healthy=%v err=%v", healthy, err)
	}
	if took < 1000*time.Millisecond || took >= window {
		t.Errorf("accepted after %s, want about timeout-2*interval (1.1s), far below the %s window", took, window)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "effective_window=1.1s") {
		t.Errorf("want one clamp ERROR naming the effective window, got %q", logs.String())
	}
	if n := strings.Count(logs.String(), "effectively disabled"); n != 1 {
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

func logRun(t *testing.T, health docker.HealthStatus, window, timeout time.Duration) string {
	t.Helper()
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true, Health: health}}}
	var logs bytes.Buffer
	u := &Updater{
		Docker: fd, HealthInterval: 5 * time.Millisecond, StartupGrace: time.Millisecond,
		StabilityWindow: window, HealthTimeout: timeout,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	if _, _, err := u.waitForHealthy(context.Background(), "x", 0); err != nil {
		t.Fatal(err)
	}
	return logs.String()
}

// A clamp that leaves under 10s (here ~110ms) while a longer window is
// configured means crash-loop detection is effectively off: ERROR, naming
// the timeout to raise (window + 2*interval).
func TestWaitForHealthy_ClampToNearZeroLogsError(t *testing.T) {
	out := logRun(t, docker.HealthNone, 5*time.Second, 120*time.Millisecond)
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "effectively disabled") ||
		!strings.Contains(out, "raise health.timeout to more than 5.01s") {
		t.Errorf("want the ERROR with the timeout to raise, got %q", out)
	}
}

// A clamp that still leaves a useful window (>= 10s) is only a WARN.
func TestWaitForHealthy_ClampWithUsefulWindowIsWarn(t *testing.T) {
	var logs bytes.Buffer
	u := &Updater{Logger: slog.New(slog.NewTextHandler(&logs, nil)), StabilityWindow: 60 * time.Second}
	eff, clamped := effectiveStabilityWindow(60*time.Second, 30*time.Second, 2*time.Second)
	u.logWindowClamp(eff, clamped, 30*time.Second, 2*time.Second)
	if strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("want WARN only, got %q", logs.String())
	}
}

// HEALTHCHECK containers never log the clamp.
func TestWaitForHealthy_HealthcheckContainerNeverLogsClamp(t *testing.T) {
	if out := logRun(t, docker.HealthHealthy, 5*time.Second, 120*time.Millisecond); out != "" {
		t.Errorf("HEALTHCHECK container logged %q", out)
	}
}

// A restart between StartContainer and the first inspect (RestartCount
// already 1 on the first poll) fails: the fresh container's baseline is 0.
func TestWaitForHealthy_FirstPollRestartCountFails(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true, RestartCount: 1}}}
	u := &Updater{Docker: fd, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond, StabilityWindow: time.Millisecond, HealthTimeout: time.Hour}
	healthy, _, err := u.waitForHealthy(context.Background(), "x", 0)
	if healthy || err == nil || !strings.Contains(err.Error(), "restart count 0 -> 1") {
		t.Fatalf("healthy=%v err=%v, want restart failure", healthy, err)
	}
}

// waitHealthy returns the engine's StartedAt at the passing poll on both
// success branches (the verified record compares engine times only), and a
// zero time on failure.
func TestWaitHealthy_ReturnsEngineStartedAt(t *testing.T) {
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	cases := map[string]struct {
		health docker.HealthStatus
		ok     bool
	}{
		"healthcheck healthy":    {docker.HealthHealthy, true},
		"no healthcheck, stable": {docker.HealthNone, true},
		"unhealthy":              {docker.HealthUnhealthy, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
				"new-x": {ID: "new-x", Running: true, StartedAt: started, Health: tc.health},
			}}
			u := &Updater{Docker: fd, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond,
				StabilityWindow: 5 * time.Millisecond, HealthTimeout: time.Second}
			ok, _, at, err := u.waitHealthy(context.Background(), "new-x", 0, 0)
			if ok != tc.ok {
				t.Fatalf("ok=%v err=%v, want %v", ok, err, tc.ok)
			}
			if tc.ok && !at.Equal(started) {
				t.Errorf("StartedAt = %v, want the engine's %v", at, started)
			}
			if !tc.ok && !at.IsZero() {
				t.Errorf("StartedAt = %v on failure, want zero", at)
			}
		})
	}
}
