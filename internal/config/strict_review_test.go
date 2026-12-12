package config

import (
	"strings"
	"testing"
	"time"
)

// S4: documents after the first used to be silently ignored.
func TestLoad_RejectsMultipleYAMLDocuments(t *testing.T) {
	_, err := Load(writeTemp(t, "docker:\n  host: unix:///x.sock\n---\nlogging:\n  level: debug\n"))
	if err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("err = %v, want multiple-documents rejection", err)
	}
	if _, err := Load(writeTemp(t, "---\ndocker:\n  host: unix:///x.sock\n")); err != nil {
		t.Fatalf("single document with leading marker must load: %v", err)
	}
}

// S5: health.timeout bounds.
func TestHealthTimeoutBounds(t *testing.T) {
	for _, c := range []struct {
		val string
		ok  bool
	}{
		{"1s", true}, {"1h", true}, {"500ms", false}, {"61m", false}, {"500h", false},
	} {
		_, err := Load(writeTemp(t, "health:\n  timeout: "+c.val+"\n  interval: 100ms\n  grace_period: 100ms\n  stability_window: 100ms\n"))
		if (err == nil) != c.ok {
			t.Errorf("health.timeout %s: err = %v, want ok=%v", c.val, err, c.ok)
		}
	}
}

// S6: threshold*interval must fit inside the timeout.
func TestHealthThresholdMustFitTimeout(t *testing.T) {
	cases := []struct {
		yaml string
		ok   bool
	}{
		{"health:\n  timeout: 60s\n  interval: 2s\n  threshold: 29\n  stability_window: 5s\n", true},
		{"health:\n  timeout: 60s\n  interval: 2s\n  threshold: 30\n  stability_window: 5s\n", false},
		{"health:\n  threshold: 100\n", false}, // against the built-in 120s/2s
		{"health:\n  timeout: 10s\n  interval: 10s\n", false},
	}
	for _, c := range cases {
		_, err := Load(writeTemp(t, c.yaml))
		if (err == nil) != c.ok {
			t.Errorf("%q: err = %v, want ok=%v", c.yaml, err, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "health.") {
			t.Errorf("%q: error does not name the health keys: %v", c.yaml, err)
		}
	}
	if _, err := Load(writeTemp(t, "health:\n  threshold: -1\n")); err == nil {
		t.Error("negative threshold accepted")
	}
}

// N1: for consumed keys whose effect is cheap to prove, the value set in the
// file must arrive in the runtime structure that consumers read.
func TestConsumedKeysRoundTripIntoRuntimeStructs(t *testing.T) {
	c, err := Load(writeTemp(t, `
health:
  timeout: 90s
  interval: 3s
  threshold: 4
  grace_period: 12s
  stability_window: 20s
snapshots:
  retention: 36h
classification:
  default_risk: breaking
  changelog_max_chars: 123
  policies:
    patch: review
`))
	if err != nil {
		t.Fatal(err)
	}
	hs, err := c.HealthSettings()
	if err != nil {
		t.Fatal(err)
	}
	if hs.Timeout.String() != "1m30s" || hs.Interval.String() != "3s" || hs.Threshold != 4 || hs.GracePeriod.String() != "12s" || hs.StabilityWindow.String() != "20s" {
		t.Errorf("health block did not round-trip: %+v", hs)
	}
	if ret, err := c.SnapshotRetention(); err != nil || ret.String() != "36h0m0s" {
		t.Errorf("snapshots.retention = %v, %v", ret, err)
	}
	cc := c.ClassifierConfig()
	if cc.Policy.Default.String() != "breaking" || cc.Policy.Patch.String() != "review" || cc.ChangelogMaxChars != 123 {
		t.Errorf("classification block did not round-trip: %+v", cc)
	}
}

func TestLoad_TrailingEmptyDocumentAllowed(t *testing.T) {
	for _, tail := range []string{"---\n", "---\n---\n", "...\n---\n# just a comment\n"} {
		if _, err := Load(writeTemp(t, "docker:\n  host: unix:///x.sock\n"+tail)); err != nil {
			t.Errorf("tail %q: %v", tail, err)
		}
	}
	_, err := Load(writeTemp(t, "docker:\n  host: unix:///x.sock\n---\n---\nlogging:\n  level: debug\n"))
	if err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("empty then non-empty doc: err = %v, want rejection", err)
	}
}

func TestCheckHealthCombination_Grace(t *testing.T) {
	if err := CheckHealthCombination(HealthSettings{Timeout: 10 * time.Second, GracePeriod: 10 * time.Second}); err == nil {
		t.Error("grace >= timeout: want error")
	}
	if err := CheckHealthCombination(HealthSettings{}); err != nil {
		t.Errorf("defaults: %v", err)
	}
}

func TestHealthStabilityWindowDefaultAndTimeoutCheck(t *testing.T) {
	c, err := Load(writeTemp(t, "docker:\n  host: unix:///x.sock\n"))
	if err != nil {
		t.Fatal(err)
	}
	hs, err := c.HealthSettings()
	if err != nil || hs.StabilityWindow != DefaultStabilityWindow || hs.Timeout != 120*time.Second {
		t.Fatalf("defaults: %+v, %v", hs, err)
	}
	for _, y := range []string{
		"health:\n  timeout: 30s\n  stability_window: 30s\n",
		"health:\n  timeout: 30s\n  stability_window: 29s\n  interval: 2s\n",
		"health:\n  timeout: 30s\n  stability_window: 26s\n  interval: 2s\n", // needs window + 2*interval < timeout
		"health:\n  stability_window: -5s\n",
		"health:\n  stability_window: soon\n",
	} {
		_, err := Load(writeTemp(t, y))
		if err == nil || !strings.Contains(err.Error(), "health.") {
			t.Errorf("%q: err = %v, want a health refusal", y, err)
		}
	}
	if _, err := Load(writeTemp(t, "health:\n  timeout: 30s\n  stability_window: 25s\n  interval: 2s\n")); err != nil {
		t.Errorf("window + 2*interval < timeout refused: %v", err)
	}
	if _, err := Load(writeTemp(t, "health:\n  timeout: 30s\n  stability_window: 10s\n")); err != nil {
		t.Errorf("window shorter than timeout refused: %v", err)
	}
	// The default window never refuses: the pre-U10k example config (timeout
	// 60s, no window) and any short timeout still load; the window is
	// clamped at run time.
	for _, y := range []string{
		"health:\n  timeout: 60s\n",
		"health:\n  timeout: 60s\n  interval: 2s\n  threshold: 1\n  grace_period: 5s\n",
		"health:\n  timeout: 10s\n",
		"health:\n  stability_window: \"\"\n",
	} {
		c, err := Load(writeTemp(t, y))
		if err != nil {
			t.Errorf("%q: refused: %v", y, err)
			continue
		}
		if hs, err := c.HealthSettings(); err != nil || hs.StabilityWindow != DefaultStabilityWindow {
			t.Errorf("%q: window = %v, %v; want the %v default", y, hs.StabilityWindow, err, DefaultStabilityWindow)
		}
	}
	if err := CheckHealthCombination(HealthSettings{Timeout: 60 * time.Second}); err != nil {
		t.Errorf("resolved 60s timeout with the default window must be accepted (clamped later): %v", err)
	}
}

func TestSnapshotRetentionConfig(t *testing.T) {
	d := Defaults()
	if r, err := d.SnapshotRetention(); err != nil || r != 24*time.Hour {
		t.Errorf("default = %v, %v", r, err)
	}
	for _, c := range []struct {
		yaml string
		want time.Duration
	}{
		{"snapshots:\n  retention: 0s\n", 0},
		{"snapshots:\n  retention: 72h\n", 72 * time.Hour},
		{"snapshots:\n  retention: \"\"\n", 24 * time.Hour},
	} {
		cfg, err := Load(writeTemp(t, c.yaml))
		if err != nil {
			t.Fatalf("%q: %v", c.yaml, err)
		}
		if r, _ := cfg.SnapshotRetention(); r != c.want {
			t.Errorf("%q: retention = %v, want %v", c.yaml, r, c.want)
		}
	}
	for _, y := range []string{
		"snapshots:\n  retention: -1h\n",
		"snapshots:\n  retention: forever\n",
		"snapshots:\n  retention: 5\n", // unitless
	} {
		if _, err := Load(writeTemp(t, y)); err == nil || !strings.Contains(err.Error(), "snapshots.retention") {
			t.Errorf("%q: err = %v", y, err)
		}
	}
	_, err := Load(writeTemp(t, "snapshots:\n  retention:\n    keep_last: 5\n"))
	if err == nil || !strings.Contains(err.Error(), "must be a duration string") {
		t.Errorf("map form: err = %v, want the new-format hint", err)
	}
}
