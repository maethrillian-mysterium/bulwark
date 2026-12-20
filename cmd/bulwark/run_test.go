package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// runTestRegistry returns the digest the daemon will see in each scan cycle.
// We mutate it between assertions to simulate "the registry just published a
// new digest" so the daemon's second scan emits a notification.
type runTestRegistry struct {
	digestForTag map[string]string
}

func (r *runTestRegistry) Resolve(_ context.Context, ref registry.Reference) (string, error) {
	if d, ok := r.digestForTag[ref.String()]; ok {
		return d, nil
	}
	return "", errors.New("not stubbed: " + ref.String())
}

// runTestDocker returns a fixed container set on every ListContainers call
// (the daemon expects the listing to refresh each cycle, so we re-use the
// same fixture intentionally).
type runTestDocker struct {
	containers []docker.Container
	images     map[string]*docker.ImageInspect
	listCalls  int32
}

func (d *runTestDocker) ListContainers(_ context.Context, _ bool) ([]docker.Container, error) {
	atomic.AddInt32(&d.listCalls, 1)
	return d.containers, nil
}
func (d *runTestDocker) InspectImage(_ context.Context, id string) (*docker.ImageInspect, error) {
	return d.images[id], nil
}

type runRecorder struct {
	mu    *bytes.Buffer
	calls int32
}

func (r *runRecorder) Name() string              { return "test" }
func (r *runRecorder) MinLevel() types.RiskLevel { return types.RiskSafe }
func (r *runRecorder) Notify(_ context.Context, e []notifier.Event) error {
	atomic.AddInt32(&r.calls, 1)
	return nil
}

func TestRun_PeriodicScanFiresAndDispatches(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dockerStub := &runTestDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image:   "lscr.io/linuxserver/sonarr:4.0.10-ls45",
			ImageID: "sha256:local",
			Labels:  map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	regStub := &runTestRegistry{digestForTag: map[string]string{
		"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:new",
	}}
	rec := &runRecorder{}

	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deps := runDeps{
		Docker:    dockerStub,
		Registry:  regStub,
		Notifiers: []notifier.Notifier{rec},
		Store:     st,
		Ctx:       ctx,
	}

	done := make(chan error, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		done <- cmdRunWith(
			[]string{
				"--listen", addr,
				"--scan-interval", "30ms",
				"--no-fetch-notes",
			},
			&stdout, &stderr,
			deps,
		)
	}()

	// Wait for the HTTP server to be ready.
	waitForReady(t, addr)

	// At least one scan should have happened by now (RunImmediately=true).
	// Allow a short grace window for the dispatcher's goroutine to land
	// its mark.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&rec.calls) >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&rec.calls); got < 1 {
		t.Fatalf("notifier calls = %d, want >=1 after initial scan", got)
	}

	// At least one Docker ListContainers call should have happened.
	if got := atomic.LoadInt32(&dockerStub.listCalls); got < 1 {
		t.Errorf("ListContainers calls = %d, want >=1", got)
	}

	// Verify the daemon also serves the DIUN webhook.
	resp, err := http.Post(
		"http://"+addr+"/api/v1/webhooks/diun",
		"application/json",
		strings.NewReader(`{"image":"ghcr.io/owner/app:1.0","digest":"sha256:irrelevant"}`),
	)
	if err != nil {
		t.Fatalf("DIUN POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("DIUN status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not shut down within 5s of context cancel")
	}

	// Scan history should contain at least one record.
	scans, err := st.ListScans(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) < 1 {
		t.Errorf("history has %d records, want >=1", len(scans))
	}
}

func TestRun_DedupSilencesRepeatScans(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	dockerStub := &runTestDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image:   "lscr.io/linuxserver/sonarr:4.0.10-ls45",
			ImageID: "sha256:local",
			Labels:  map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	regStub := &runTestRegistry{digestForTag: map[string]string{
		"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:new",
	}}
	rec := &runRecorder{}

	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Frozen time so dedup TTL is deterministic.
	now := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	deps := runDeps{
		Docker:    dockerStub,
		Registry:  regStub,
		Notifiers: []notifier.Notifier{rec},
		Store:     st,
		Ctx:       ctx,
		Now:       func() time.Time { return now },
	}

	done := make(chan error, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		done <- cmdRunWith(
			[]string{
				"--listen", addr,
				"--scan-interval", "20ms",
				"--no-fetch-notes",
				"--dedup-ttl", "24h",
			},
			&stdout, &stderr,
			deps,
		)
	}()
	waitForReady(t, addr)

	// Wait until at least three cycles have run (a fixed sleep was flaky
	// on a loaded CI runner, where one cycle with an apply can take most
	// of it).
	deadline := time.Now().Add(10 * time.Second)
	for atomic.LoadInt32(&dockerStub.listCalls) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	// Multiple scan cycles ran, but Now was frozen so dedup TTL silenced
	// every scan after the first. Notifier should have been called exactly
	// once.
	if got := atomic.LoadInt32(&rec.calls); got != 1 {
		t.Errorf("notifier calls = %d, want 1 (dedup must silence repeats with frozen clock)", got)
	}
	if got := atomic.LoadInt32(&dockerStub.listCalls); got < 3 {
		t.Errorf("ListContainers calls = %d, want >=3 (multiple scan cycles)", got)
	}
}

func TestRun_NoDockerDisablesScheduler(t *testing.T) {
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deps := runDeps{Ctx: ctx}

	done := make(chan error, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		done <- cmdRunWith(
			[]string{
				"--listen", addr,
				"--no-docker",
				"--scan-interval", "10ms",
				"--no-fetch-notes",
			},
			&stdout, &stderr,
			deps,
		)
	}()
	waitForReady(t, addr)

	// Confirm the HTTP server is still serving despite no scheduler running.
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz status = %d body=%s", resp.StatusCode, body)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("run did not shut down in --no-docker mode")
	}
}

func TestRun_RejectsInvalidCron(t *testing.T) {
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deps := runDeps{Ctx: ctx}
	var stdout, stderr bytes.Buffer
	err := cmdRunWith(
		[]string{"--listen", addr, "--cron", "not a cron expr", "--no-docker"},
		&stdout, &stderr,
		deps,
	)
	if err == nil {
		t.Fatal("expected error for invalid cron expression")
	}
	if !strings.Contains(err.Error(), "cron") {
		t.Errorf("error should mention cron: %v", err)
	}
}

func TestRun_RejectsUnknownArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := cmdRun([]string{"unexpected"}, &stdout, &stderr); err == nil {
		t.Error("expected error for unexpected positional arg")
	}
}

func TestRun_NoInitialScanFlagDelaysFirstCycle(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	dockerStub := &runTestDocker{}
	regStub := &runTestRegistry{}

	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deps := runDeps{
		Docker:   dockerStub,
		Registry: regStub,
		Store:    st,
		Ctx:      ctx,
	}

	done := make(chan error, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		done <- cmdRunWith(
			[]string{
				"--listen", addr,
				"--scan-interval", "1h", // long enough we won't tick during the test
				"--no-initial-scan",
				"--no-fetch-notes",
			},
			&stdout, &stderr,
			deps,
		)
	}()
	waitForReady(t, addr)

	// Confirm no scan happened despite the daemon being ready.
	time.Sleep(50 * time.Millisecond)
	if got := atomic.LoadInt32(&dockerStub.listCalls); got != 0 {
		t.Errorf("ListContainers calls = %d, want 0 (--no-initial-scan)", got)
	}
	cancel()
	<-done
}

// `bulwark run --data-dir X` without --config: the dashboard settings layer
// onto the built-in defaults, and the first scan cycle completes (it used to
// panic on a nil config).
func TestRun_DataDirWithoutConfigScans(t *testing.T) {
	dataDir := t.TempDir()
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	dockerStub := &runTestDocker{
		containers: []docker.Container{{
			ID: "c1", Name: "sonarr",
			Image:   "lscr.io/linuxserver/sonarr:4.0.10-ls45",
			ImageID: "sha256:local",
			Labels:  map[string]string{},
		}},
		images: map[string]*docker.ImageInspect{
			"sha256:local": {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	regStub := &runTestRegistry{digestForTag: map[string]string{
		"lscr.io/linuxserver/sonarr:4.0.10-ls45": "sha256:new",
	}}
	// A dashboard classification edit saved earlier must drive the scan.
	cs, err := configstore.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	breaking := "breaking"
	all := &configstore.PolicyOverride{Patch: &breaking, Minor: &breaking, Major: &breaking,
		Digest: &breaking, Latest: &breaking, LSIORebuild: &breaking, Prerelease: &breaking}
	if err := cs.SetSettings(configstore.SettingsOverride{
		Classification: &configstore.ClassificationOverride{DefaultRisk: &breaking, Policies: all},
	}); err != nil {
		t.Fatal(err)
	}
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- cmdRunWith([]string{"--listen", addr, "--data-dir", dataDir, "--scan-interval", "1h", "--no-fetch-notes"},
			&stdout, &stderr, runDeps{Docker: dockerStub, Registry: regStub, Store: st, Ctx: ctx})
	}()
	waitForReady(t, addr)
	deadline := time.Now().Add(2 * time.Second)
	for {
		scans, err := st.ListScans(0)
		if err != nil {
			t.Fatal(err)
		}
		if len(scans) >= 1 {
			// ListScans strips results; read the full record.
			full, err := st.GetScan(scans[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(full.Results) != 1 || full.Results[0].Level != types.RiskBreaking {
				t.Fatalf("scan results = %+v, want sonarr classified breaking by the dashboard policy", full.Results)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no scan recorded: the first cycle did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("run returned error: %v", err)
		}
		if log := stderr.String(); !strings.Contains(log, "dashboard settings apply over the built-in defaults") ||
			!strings.Contains(log, "classification") {
			t.Errorf("startup did not warn that dashboard settings apply without --config:\n%s", log)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not shut down")
	}
}

// Without --config, dashboard settings still apply: a dashboard cron drives
// the startup schedule, and a dashboard snapshot backend is honoured (here
// a broken one is refused) instead of being silently dropped.
func TestRun_DashboardSettingsApplyWithoutConfig(t *testing.T) {
	cs, err := configstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cron := "0 3 * * *"
	backend := "proxmox" // no URL/token: refused when built
	if err := cs.SetSettings(configstore.SettingsOverride{
		Schedule:  &configstore.ScheduleOverride{CheckCron: &cron},
		Snapshots: &configstore.SnapshotsOverride{Backend: &backend},
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := resolveStartupSchedule(nil, cs, scheduleFlags{interval: 6 * time.Hour})
	if got != cron {
		t.Fatalf("startup cron = %q, want the dashboard's %q", got, cron)
	}
	// An explicit --scan-interval still pins the schedule.
	if got, _ := resolveStartupSchedule(nil, cs, scheduleFlags{intervalSet: true, interval: time.Hour}); got != "" {
		t.Fatalf("--scan-interval must win over the dashboard cron, got cron %q", got)
	}
	// So does an explicit --cron.
	if got, _ := resolveStartupSchedule(nil, cs, scheduleFlags{cronSet: true, cron: "*/5 * * * *"}); got != "*/5 * * * *" {
		t.Fatalf("--cron must win over the dashboard cron, got %q", got)
	}
	if _, err := buildSnapshotBackendStrict(nil, cs, slog.Default()); err == nil {
		t.Fatal("a dashboard snapshot backend must be built (and here refused) without --config, not ignored")
	}
	if got := dashboardSections(cs.Settings()); strings.Join(got, ",") != "schedule,snapshots" {
		t.Fatalf("dashboardSections = %v, want schedule,snapshots (logged at startup)", got)
	}
}
