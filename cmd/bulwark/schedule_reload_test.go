package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/scheduler"
)

func TestReloadSchedule(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	noSched := loadCfg(t, "docker:\n  host: unix:///x.sock\n")
	cronCfg := loadCfg(t, "schedule:\n  check: \"0 4 * * *\"\n")
	intervalCfg := loadCfg(t, "schedule:\n  scan_interval: 2h\n")

	apply := func(eff int, f scheduleFlags, act activeSchedule) ([]string, activeSchedule) {
		var calls []string
		set := func(c *scheduler.CronSchedule) {
			if c == nil {
				calls = append(calls, "nil")
				return
			}
			calls = append(calls, c.String())
		}
		switch eff {
		case 0:
			reloadSchedule(&sync.Mutex{}, func() *config.Config { return noSched }, f, &act, set, logger)
		case 1:
			reloadSchedule(&sync.Mutex{}, func() *config.Config { return cronCfg }, f, &act, set, logger)
		case 2:
			reloadSchedule(&sync.Mutex{}, func() *config.Config { return intervalCfg }, f, &act, set, logger)
		}
		return calls, act
	}

	// Regression: started with --cron, config has no schedule.check, any
	// dashboard save must NOT stop the cron loop (SetCron(nil)).
	f := scheduleFlags{cronSet: true, cron: "0 3 * * *", interval: 6 * time.Hour}
	act := activeSchedule{cron: "0 3 * * *", interval: 6 * time.Hour}
	if calls, got := apply(0, f, act); len(calls) != 0 || got != act {
		t.Fatalf("--cron daemon touched by reload: calls=%v active=%+v", calls, got)
	}
	// Explicit --cron beats a config schedule.check on reload too.
	if calls, got := apply(1, f, act); len(calls) != 0 || got != act {
		t.Fatalf("explicit --cron overridden by config on reload: calls=%v active=%+v", calls, got)
	}
	// Config-file cron daemon: a different dashboard cron hot-swaps.
	f2 := scheduleFlags{interval: 6 * time.Hour}
	act2 := activeSchedule{cron: "0 3 * * *", interval: 6 * time.Hour}
	calls, got := apply(1, f2, act2)
	if len(calls) != 1 || got.cron != "0 4 * * *" {
		t.Fatalf("cron swap not applied: calls=%v active=%+v", calls, got)
	}
	// Cron daemon where the config now has no cron: keep running, never nil.
	if calls, got := apply(0, f2, act2); len(calls) != 0 || got != act2 {
		t.Fatalf("cron daemon stopped by reload without schedule.check: calls=%v active=%+v", calls, got)
	}
	// Interval daemon: cron mode switch needs a restart; interval kept.
	f3 := scheduleFlags{interval: 6 * time.Hour}
	act3 := activeSchedule{interval: 6 * time.Hour}
	if calls, got := apply(1, f3, act3); len(calls) != 0 || got != act3 {
		t.Fatalf("interval daemon switched modes at runtime: calls=%v active=%+v", calls, got)
	}
	// Explicit --scan-interval is respected on reload (config cron ignored).
	f4 := scheduleFlags{intervalSet: true, interval: time.Hour}
	act4 := activeSchedule{interval: time.Hour}
	if calls, got := apply(1, f4, act4); len(calls) != 0 || got != act4 {
		t.Fatalf("explicit --scan-interval not respected: calls=%v active=%+v", calls, got)
	}
}

// The dashboard logging override is applied to the daemon logger at startup.
func TestNewLoggerWithOverrides_AppliesDashboardLogging(t *testing.T) {
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PatchSection("logging", []byte(`{"level":"error","format":"json"}`), json.Unmarshal); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	lg := newLoggerWithOverrides(&buf, loadCfg(t, "logging:\n  level: debug\n"), cs, false)
	lg.Info("hidden")
	lg.Error("shown")
	out := buf.String()
	if strings.Contains(out, "hidden") || !strings.Contains(out, `"msg":"shown"`) {
		t.Fatalf("override not applied (want error level + json), got %q", out)
	}
}

// A dashboard schedule.check is applied at startup (restart), not only on
// hot-reload, unless an explicit flag wins.
func TestResolveStartupSchedule_AppliesDashboardCheck(t *testing.T) {
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PatchSection("schedule", []byte(`{"check":"0 5 * * *"}`), json.Unmarshal); err != nil {
		t.Fatal(err)
	}
	loaded := loadCfg(t, "docker:\n  host: unix:///x.sock\n")
	def := scheduleFlags{interval: 6 * time.Hour}
	if cron, _ := resolveStartupSchedule(loaded, cs, def); cron != "0 5 * * *" {
		t.Errorf("cron = %q, want dashboard value", cron)
	}
	if cron, _ := resolveStartupSchedule(loaded, nil, def); cron != "" {
		t.Errorf("without configstore cron = %q, want none", cron)
	}
	if cron, _ := resolveStartupSchedule(loaded, cs, scheduleFlags{cronSet: true, cron: "0 3 * * *", interval: time.Hour}); cron != "0 3 * * *" {
		t.Errorf("--cron must beat dashboard, got %q", cron)
	}
}

// ReloadConfig is called concurrently by HTTP handlers; hammer it under -race.
func TestReloadSchedule_ConcurrentRace(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfgs := []*config.Config{
		loadCfg(t, "schedule:\n  check: \"0 4 * * *\"\n"),
		loadCfg(t, "schedule:\n  check: \"0 5 * * *\"\n"),
		loadCfg(t, "schedule:\n  check: \"0 6 * * *\"\n"),
	}
	var mu sync.Mutex
	f := scheduleFlags{}
	act := activeSchedule{cron: "0 3 * * *", interval: 6 * time.Hour}
	var calls atomic.Int64
	set := func(*scheduler.CronSchedule) { calls.Add(1) }
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				c := cfgs[(g+i)%len(cfgs)]
				reloadSchedule(&mu, func() *config.Config { return c }, f, &act, set, logger)
			}
		}(g)
	}
	wg.Wait()
	if calls.Load() == 0 {
		t.Fatal("SetCron never called")
	}
}

// Explicit --cron / --scan-interval beat a dashboard schedule.check at startup.
func TestResolveStartupSchedule_FlagBeatsDashboard(t *testing.T) {
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PatchSection("schedule", []byte(`{"check":"0 5 * * *"}`), func(b []byte, v any) error { return json.Unmarshal(b, v) }); err != nil {
		t.Fatal(err)
	}
	loaded := config.Defaults()
	cron, _ := resolveStartupSchedule(loaded, cs, scheduleFlags{cronSet: true, cron: "0 3 * * *", interval: 6 * time.Hour})
	if cron != "0 3 * * *" {
		t.Errorf("--cron lost to dashboard: %q", cron)
	}
	cron, iv := resolveStartupSchedule(loaded, cs, scheduleFlags{intervalSet: true, interval: time.Hour})
	if cron != "" || iv != time.Hour {
		t.Errorf("--scan-interval lost to dashboard: cron=%q iv=%v", cron, iv)
	}
	cron, _ = resolveStartupSchedule(loaded, cs, scheduleFlags{interval: 6 * time.Hour})
	if cron != "0 5 * * *" {
		t.Errorf("dashboard cron not applied without flags: %q", cron)
	}
}

// Without --config a dashboard cron edit hot-reloads a cron scheduler,
// like it does with a config file.
func TestReloadDashboardSchedule_WithoutConfig(t *testing.T) {
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cron := "0 5 * * *"
	if err := cs.SetSettings(configstore.SettingsOverride{Schedule: &configstore.ScheduleOverride{CheckCron: &cron}}); err != nil {
		t.Fatal(err)
	}
	var got []string
	act := activeSchedule{cron: "0 3 * * *"}
	reloadDashboardSchedule(&sync.Mutex{}, nil, cs, scheduleFlags{}, &act,
		func(c *scheduler.CronSchedule) { got = append(got, c.String()) },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if len(got) != 1 || act.cron != cron {
		t.Fatalf("setCron calls = %v, active = %q; want the dashboard cron %q hot-reloaded", got, act.cron, cron)
	}
}
