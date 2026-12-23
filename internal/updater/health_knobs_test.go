package updater

import (
	"context"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// health.threshold: N consecutive healthy polls are required, and a
// non-healthy poll resets the run.
func TestWaitForHealthy_ThresholdRequiresConsecutiveHealthy(t *testing.T) {
	seq := []docker.HealthStatus{
		docker.HealthHealthy, docker.HealthStarting, // run reset
		docker.HealthHealthy, docker.HealthHealthy, docker.HealthHealthy,
	}
	polls := 0
	fd := &fakeDocker{
		containers: map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true}},
		healthTimeline: func(_ int) docker.HealthStatus {
			s := seq[polls]
			if polls < len(seq)-1 {
				polls++
			}
			return s
		},
	}
	u := &Updater{
		Docker:          fd,
		HealthInterval:  time.Millisecond,
		StartupGrace:    time.Millisecond,
		StabilityWindow: time.Millisecond,
		HealthTimeout:   time.Second,
		HealthThreshold: 3,
	}
	healthy, _, err := u.waitForHealthy(context.Background(), "x", 0)
	if err != nil || !healthy {
		t.Fatalf("healthy=%v err=%v", healthy, err)
	}
	if polls != len(seq)-1 {
		t.Errorf("returned after %d polls, want to consume the whole sequence (%d): threshold ignored or run not reset", polls+1, len(seq))
	}
}

func TestWaitForHealthy_DefaultThresholdFirstHealthyWins(t *testing.T) {
	fd := &fakeDocker{
		containers:     map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true}},
		healthTimeline: func(_ int) docker.HealthStatus { return docker.HealthHealthy },
	}
	u := &Updater{Docker: fd, HealthInterval: time.Millisecond, HealthTimeout: time.Second}
	if healthy, _, err := u.waitForHealthy(context.Background(), "x", 0); err != nil || !healthy {
		t.Fatalf("healthy=%v err=%v", healthy, err)
	}
}

// bulwark.health.timeout: the per-apply override beats Updater.HealthTimeout.
func TestWaitForHealthy_PerApplyTimeoutOverride(t *testing.T) {
	fd := &fakeDocker{
		containers:     map[string]*docker.ContainerInspect{"x": {ID: "x", Running: true}},
		healthTimeline: func(_ int) docker.HealthStatus { return docker.HealthStarting },
	}
	u := &Updater{Docker: fd, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond, HealthTimeout: time.Hour}
	start := time.Now()
	healthy, _, err := u.waitForHealthyWithTimeout(context.Background(), "x", 0, 20*time.Millisecond)
	if healthy || err == nil {
		t.Fatalf("want timeout, got healthy=%v err=%v", healthy, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("override ignored: waited on the 1h daemon timeout")
	}
}
