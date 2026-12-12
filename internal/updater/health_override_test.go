package updater

import (
	"testing"
	"time"
)

func TestCheckHealthTimeoutOverride(t *testing.T) {
	u := &Updater{HealthInterval: 10 * time.Second, HealthThreshold: 3, StartupGrace: 5 * time.Second, StabilityWindow: 10 * time.Second}
	cases := []struct {
		d       time.Duration
		wantErr bool
	}{
		{0, false},                // no override
		{30 * time.Second, true},  // == threshold*interval
		{20 * time.Second, true},  // < threshold*interval
		{31 * time.Second, false}, // fits
		{40 * time.Second, false}, // == window + interval + 20s
	}
	for _, c := range cases {
		if err := u.checkHealthTimeoutOverride(c.d); (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", c.d, err, c.wantErr)
		}
	}
	g := &Updater{StartupGrace: 30 * time.Second}
	if g.checkHealthTimeoutOverride(20*time.Second) == nil {
		t.Error("timeout <= grace: want error")
	}
	if (&Updater{}).checkHealthTimeoutOverride(3*time.Second) == nil {
		t.Error("timeout <= default grace: want error")
	}
	// The stability window never refuses a label: a 60s label with the
	// default 60s window is accepted (the window is clamped when it runs).
	w := &Updater{HealthInterval: 2 * time.Second, StartupGrace: 5 * time.Second}
	for _, d := range []time.Duration{10 * time.Second, 60 * time.Second, 65 * time.Second} {
		if err := w.checkHealthTimeoutOverride(d); err != nil {
			t.Errorf("label %s refused because of the stability window: %v", d, err)
		}
	}
}

// A label timeout that guarantees a rollback is refused before any Docker
// call (nil Docker would panic if the pipeline started).
func TestApplyWithOptions_RefusesImpossibleHealthTimeout(t *testing.T) {
	u := &Updater{}
	res := u.ApplyWithOptions(t.Context(), "id", "img@sha256:abc", ApplyOptions{HealthTimeout: 2 * time.Second})
	if res.Err == nil {
		t.Fatal("want refusal")
	}
}

func TestEffectiveStabilityWindow(t *testing.T) {
	cases := []struct {
		window, timeout, interval time.Duration
		want                      time.Duration
		clamped                   bool
	}{
		{60 * time.Second, 120 * time.Second, 2 * time.Second, 60 * time.Second, false},
		{60 * time.Second, 60 * time.Second, 2 * time.Second, 56 * time.Second, true},
		{60 * time.Second, 30 * time.Second, 2 * time.Second, 26 * time.Second, true},
		{60 * time.Second, 3 * time.Second, 2 * time.Second, 0, true},
	}
	for _, c := range cases {
		got, cl := effectiveStabilityWindow(c.window, c.timeout, c.interval)
		if got != c.want || cl != c.clamped {
			t.Errorf("window %s timeout %s interval %s: got %s clamped=%v, want %s clamped=%v", c.window, c.timeout, c.interval, got, cl, c.want, c.clamped)
		}
	}
}
