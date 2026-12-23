package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

func loadCfg(t *testing.T, body string) *config.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// --- health.timeout vs --health-timeout ------------------------------------

func TestResolveHealth_Precedence(t *testing.T) {
	const flagDefault = 120 * time.Second
	explicit := loadCfg(t, "health:\n  timeout: 300s\n")
	unset := loadCfg(t, "docker:\n  host: unix:///x.sock\n")
	ui := "100s"
	dash := explicit.WithUISettings(configstore.SettingsOverride{Health: &configstore.HealthOverride{Timeout: &ui}}.ToUISettings())

	cases := []struct {
		name    string
		cfg     *config.Config
		flag    time.Duration
		flagSet bool
		want    time.Duration
	}{
		{"no config: flag value", nil, 90 * time.Second, true, 90 * time.Second},
		{"explicit flag beats config default", unset, 90 * time.Second, true, 90 * time.Second},
		{"explicit flag beats explicit config", explicit, 90 * time.Second, true, 90 * time.Second},
		{"explicit config beats built-in default", explicit, flagDefault, false, 300 * time.Second},
		{"unset config keeps built-in default", unset, flagDefault, false, flagDefault},
		{"explicit flag beats dashboard override", dash, 90 * time.Second, true, 90 * time.Second},
		{"dashboard override beats file config without flag", dash, flagDefault, false, 100 * time.Second},
	}
	for _, c := range cases {
		got, err := resolveHealth(c.cfg, c.flag, c.flagSet)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got.Timeout != c.want {
			t.Errorf("%s: timeout = %v, want %v", c.name, got.Timeout, c.want)
		}
	}
}

// health.interval / threshold / grace_period reach the updater.
func TestResolveHealth_AppliesIntervalThresholdGrace(t *testing.T) {
	cfg := loadCfg(t, "health:\n  timeout: 90s\n  interval: 7s\n  threshold: 4\n  grace_period: 12s\n  stability_window: 20s\n")
	hs, err := resolveHealth(cfg, time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	u := &updater.Updater{}
	hs.applyTo(u)
	if u.HealthTimeout != 90*time.Second || u.HealthInterval != 7*time.Second || u.HealthThreshold != 4 || u.StartupGrace != 12*time.Second || u.StabilityWindow != 20*time.Second {
		t.Fatalf("updater not configured from health block: %+v", u)
	}
}

// Defaults must not shadow the built-in updater behaviour.
func TestResolveHealth_DefaultsMatchBuiltins(t *testing.T) {
	hs, err := resolveHealth(config.Defaults(), 2*time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	if hs.Timeout != 2*time.Minute || hs.StabilityWindow != time.Minute || hs.Interval != 2*time.Second || hs.GracePeriod != 5*time.Second || hs.Threshold != 1 {
		t.Fatalf("defaults changed behaviour: %+v", hs)
	}
}

// --- schedule.check vs scan_interval ---------------------------------------

func TestResolveSchedule_Precedence(t *testing.T) {
	const def = 6 * time.Hour
	interval := loadCfg(t, "schedule:\n  scan_interval: 30m\n")
	cronCfg := loadCfg(t, "schedule:\n  check: '0 3 * * *'\n")
	none := loadCfg(t, "docker:\n  host: unix:///x.sock\n")

	cases := []struct {
		name         string
		cfg          *config.Config
		cronSet, ivS bool
		cron         string
		iv           time.Duration
		wantCron     string
		wantIv       time.Duration
	}{
		{"scan_interval is not shadowed by a config cron default", interval, false, false, "", def, "", 30 * time.Minute},
		{"explicit config cron used", cronCfg, false, false, "", def, "0 3 * * *", def},
		{"no schedule keys: built-in default", none, false, false, "", def, "", def},
		{"explicit --scan-interval beats config scan_interval", interval, false, true, "", 10 * time.Minute, "", 10 * time.Minute},
		{"explicit --scan-interval beats config cron", cronCfg, false, true, "", 10 * time.Minute, "", 10 * time.Minute},
		{"explicit --cron beats config cron", cronCfg, true, false, "*/5 * * * *", def, "*/5 * * * *", def},
		{"explicit --cron beats config scan_interval", interval, true, false, "*/5 * * * *", def, "*/5 * * * *", 30 * time.Minute},
		{"no config", nil, false, false, "", def, "", def},
	}
	for _, c := range cases {
		gc, gi := resolveSchedule(c.cfg, c.cronSet, c.ivS, c.cron, c.iv)
		if gc != c.wantCron || gi != c.wantIv {
			t.Errorf("%s: got (%q,%v), want (%q,%v)", c.name, gc, gi, c.wantCron, c.wantIv)
		}
	}
}

// --- logging.level / logging.format ----------------------------------------

func TestNewLogger_LevelAndFormat(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(&buf, loadCfg(t, "logging:\n  level: warn\n  format: json\n"), false)
	l.Info("hidden")
	l.Warn("shown")
	out := buf.String()
	if strings.Contains(out, "hidden") || !strings.Contains(out, `"msg":"shown"`) {
		t.Fatalf("level=warn format=json not honoured: %q", out)
	}

	buf.Reset()
	l = newLogger(&buf, loadCfg(t, "logging:\n  level: debug\n  format: text\n"), false)
	l.Debug("dbg")
	if !strings.Contains(buf.String(), "msg=dbg") {
		t.Fatalf("debug/text not honoured: %q", buf.String())
	}

	// -v forces debug even when the config says error.
	buf.Reset()
	l = newLogger(&buf, loadCfg(t, "logging:\n  level: error\n"), true)
	l.Debug("forced")
	if !strings.Contains(buf.String(), "forced") {
		t.Fatalf("-v must force debug: %q", buf.String())
	}

	// No config: classic text/info logger.
	buf.Reset()
	l = newLogger(&buf, nil, false)
	l.Debug("no")
	l.Info("yes")
	if strings.Contains(buf.String(), "no") || !strings.Contains(buf.String(), "msg=yes") {
		t.Fatalf("nil config logger = %q", buf.String())
	}
}

// --- startup strictness through the real command ---------------------------

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun_StartupFailsOnUnknownOrUnimplementedKeys(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"unknown key":                 {"docker:\n  hots: x\n", "docker.hots"},
		"not implemented key":         {"overrides:\n  stacks:\n    web:\n      schedule: '0 3 * * *'\n", "overrides.stacks.web.schedule"},
		"container override field":    {"overrides:\n  containers:\n    web:\n      health_timeout: 5m\n", "overrides.containers.web.health_timeout"},
		"container hook outside root": {"overrides:\n  containers:\n    web:\n      pre_update_hook: /bin/sh\n", "overrides.containers.web.pre_update_hook"},
		"invalid logging level":       {"logging:\n  level: loud\n", "logging.level"},
		"cron and interval both":      {"schedule:\n  check: '0 3 * * *'\n  scan_interval: 1h\n", "schedule.check"},
		"invalid health duration":     {"health:\n  timeout: soon\n", "health.timeout"},
		"old retention map form":      {"snapshots:\n  retention:\n    keep_last: 5\n", "snapshots.retention must be a duration string"},
	}
	for name, c := range cases {
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := cmdRunWith([]string{"--config", writeCfg(t, c.body), "--no-docker", "--listen", "127.0.0.1:0"}, &out, &errb, runDeps{Ctx: ctx})
		cancel()
		if err == nil {
			t.Errorf("%s: run must fail at startup", name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not name %q", name, err, c.want)
		}
	}
}

// syncBuf is a goroutine-safe log sink for tests that read logs while the
// daemon is still running.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// api.enabled=false: the daemon runs without serving the HTTP API; serve
// refuses outright.
func TestRun_APIDisabledServesNothing(t *testing.T) {
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var out bytes.Buffer
	errb := &syncBuf{}
	go func() {
		done <- cmdRunWith([]string{"--config", writeCfg(t, "api:\n  enabled: false\n"), "--no-docker", "--listen", addr}, &out, errb, runDeps{Ctx: ctx})
	}()
	// Wait for the daemon's own readiness signal (it logs the api.enabled
	// notice at the point where it would otherwise start serving), so the
	// no-listener assertion below can actually fail.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(errb.String(), "api.enabled=false") {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("daemon never reached the serve point; log: %s", errb.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Error("api.enabled=false but the listen address accepted a connection")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not shut down")
	}
}

func TestServe_APIDisabledRefuses(t *testing.T) {
	var out, errb bytes.Buffer
	err := cmdServeWith([]string{"--config", writeCfg(t, "api:\n  enabled: false\n"), "--listen", "127.0.0.1:0"}, &out, &errb, serveDeps{})
	if err == nil || !strings.Contains(err.Error(), "api.enabled") {
		t.Fatalf("serve must refuse api.enabled=false: %v", err)
	}
}

// The cross-check runs on the FINAL resolved values: a flag timeout that is
// individually in range but too short for the config's interval/threshold (or
// the startup grace) fails instead of guaranteeing a rollback.
func TestResolveHealth_CrossChecksResolvedValues(t *testing.T) {
	cfg := loadCfg(t, "health:\n  interval: 10s\n  threshold: 3\n") // needs 30s
	if _, err := resolveHealth(cfg, 20*time.Second, true); err == nil {
		t.Error("flag 20s with 3*10s polling: want error")
	}
	if _, err := resolveHealth(cfg, 100*time.Second, true); err != nil {
		t.Errorf("flag 100s: %v", err)
	}
	// 60s fits interval*threshold; the default 60s stability window no
	// longer refuses it (the updater clamps the window instead).
	if hr, err := resolveHealth(cfg, 60*time.Second, true); err != nil || hr.Timeout != 60*time.Second {
		t.Errorf("--health-timeout 60s with the default stability window: %v (timeout %v), want accepted", err, hr.Timeout)
	}
	if _, err := resolveHealth(nil, 3*time.Second, true); err == nil {
		t.Error("flag 3s <= default 5s grace: want error")
	}
}

func TestCheckHealthTimeoutFlag(t *testing.T) {
	for _, d := range []time.Duration{0, time.Millisecond, 2 * time.Hour} {
		if checkHealthTimeoutFlag(d) == nil {
			t.Errorf("%s: want error", d)
		}
	}
	if err := checkHealthTimeoutFlag(time.Minute); err != nil {
		t.Error(err)
	}
}

func TestPinnedSettings(t *testing.T) {
	got := pinnedSettings(scheduleFlags{cronSet: true}, true, true)
	want := []string{"schedule.check/--cron", "health.timeout/--health-timeout", "logging.level/-v"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, p := range got {
		if p.Field+"/"+p.Flag != want[i] {
			t.Errorf("pinned[%d] = %v, want %s", i, p, want[i])
		}
	}
	if got := pinnedSettings(scheduleFlags{intervalSet: true}, false, false); len(got) != 1 || got[0].Flag != "--scan-interval" {
		t.Errorf("interval pin = %v", got)
	}
	if got := pinnedSettings(scheduleFlags{}, false, false); len(got) != 0 {
		t.Errorf("nothing passed, pinned = %v", got)
	}
}

// A dashboard health edit that fits its own timeout but not the timeout the
// --health-timeout flag pins is refused with a message naming the flag,
// instead of being saved and then ignored at every scan.
func TestCheckHealthWithFlag_PinnedTimeout(t *testing.T) {
	cfg := loadCfg(t, "health:\n  timeout: 90s\n  interval: 10s\n  threshold: 4\n")
	if err := checkHealthWithFlag(cfg, 90*time.Second, false); err != nil {
		t.Fatalf("unpinned: %v", err)
	}
	err := checkHealthWithFlag(cfg, 30*time.Second, true)
	if err == nil || !strings.Contains(err.Error(), "--health-timeout") || !strings.Contains(err.Error(), "30s") {
		t.Fatalf("pinned 30s with 4x10s must be refused naming the flag, got %v", err)
	}
}

// Scan cycles never overlap: a second caller waits for the running one, and
// gives up when its context ends.
func TestSerializeScans(t *testing.T) {
	var running, maxRunning int32
	release := make(chan struct{})
	scans := serializeScans(func(context.Context, *api.ScanFilter) error {
		n := atomic.AddInt32(&running, 1)
		for {
			m := atomic.LoadInt32(&maxRunning)
			if n <= m || atomic.CompareAndSwapInt32(&maxRunning, m, n) {
				break
			}
		}
		<-release
		atomic.AddInt32(&running, -1)
		return nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = scans.Run(context.Background()) }()
	}
	// A caller whose context ends while a scan runs gives up.
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := scans.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting caller: err = %v, want deadline exceeded", err)
	}
	// A manual trigger does not queue behind the running scan.
	if err := scans.TryRun(context.Background()); !errors.Is(err, errScanRunning) {
		t.Fatalf("manual trigger during a scan: err = %v, want errScanRunning", err)
	}
	close(release)
	wg.Wait()
	if maxRunning != 1 {
		t.Fatalf("%d scans ran at once, want 1", maxRunning)
	}
	// Idle: a manual trigger runs.
	if err := scans.TryRun(context.Background()); err != nil {
		t.Fatalf("manual trigger when idle: %v", err)
	}
}
