package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
)

// twoUpdatesFixture runs a cycle over two containers that both have a SAFE,
// approved update, and returns the images the updater pulled.
func runTwoUpdates(t *testing.T, only *api.ScanFilter) (pulled []string, results []scanner.Result) {
	t.Helper()
	return runTwoUpdatesReady(t, only, nil)
}

func runTwoUpdatesReady(t *testing.T, only *api.ScanFilter, ready func(context.Context) bool) (pulled []string, results []scanner.Result) {
	t.Helper()
	st, _ := store.Open(t.TempDir())
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "id-s", Name: "sonarr", Image: "registry.example.com/acme/sonarr:4.0.10", ImageID: "sha256:ls", Labels: map[string]string{}},
			{ID: "id-r", Name: "radarr", Image: "registry.example.com/acme/radarr:5.1.0", ImageID: "sha256:lr", Labels: map[string]string{}},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:ls": {RepoDigests: []string{"registry.example.com/acme/sonarr@sha256:old1"}},
			"sha256:lr": {RepoDigests: []string{"registry.example.com/acme/radarr@sha256:old2"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"registry.example.com/acme/sonarr:4.0.10": "sha256:new1",
		"registry.example.com/acme/radarr:5.1.0":  "sha256:new2",
	}}
	pinAll(t, st, fd, fr)
	mk := func(id, name, img string) *docker.ContainerInspect {
		return &docker.ContainerInspect{
			ID: id, Name: "/" + name, Image: "sha256:old", ImageRef: img, Running: true,
			Config:          json.RawMessage(`{"Image":"` + img + `"}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{"n":{}}}`),
		}
	}
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"id-s": mk("id-s", "sonarr", "registry.example.com/acme/sonarr:4.0.10"),
			"id-r": mk("id-r", "radarr", "registry.example.com/acme/radarr:5.1.0"),
		},
	}
	upd := &updater.Updater{Docker: stub, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	cfg := config.Defaults()
	cfg.Snapshots.Backend = "none"
	cfg.Snapshots.AllowApplyWithoutBackend = true
	res, err := runScanCycle(context.Background(), scanCycleConfig{
		Scanner:   &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg},
		Store:     st,
		Updater:   upd,
		Apply:     true,
		Gate:      scanGate(),
		ApplyOnly: applyOnlyFor(only),
		Now:       time.Now,

		RecoveryReady: ready,
	})
	if err != nil {
		t.Fatal(err)
	}
	stub.pullMu.Lock()
	n, pulls := len(stub.pullOrder), atomic.LoadInt32(&stub.pulls)
	stub.pullMu.Unlock()
	if int(pulls) != n {
		t.Fatalf("pull counter %d disagrees with the pull log (%d)", pulls, n)
	}
	stub.pullMu.Lock()
	defer stub.pullMu.Unlock()
	return append([]string(nil), stub.pullOrder...), res.Results
}

func TestRunScanCycle_NoFilterAppliesEverything(t *testing.T) {
	pulled, results := runTwoUpdates(t, nil)
	if len(pulled) != 2 {
		t.Fatalf("no filter must apply both updates, pulled %v", pulled)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d", len(results))
	}
}

func TestRunScanCycle_ApplyOnlyLimitsApplyButScansEverything(t *testing.T) {
	f, err := api.ParseScanFilter([]string{"registry.example.com/acme/sonarr"})
	if err != nil {
		t.Fatal(err)
	}
	pulled, results := runTwoUpdates(t, &f)
	if len(pulled) != 1 || !strings.Contains(pulled[0], "sonarr") {
		t.Fatalf("only sonarr may be applied, pulled %v", pulled)
	}
	if len(results) != 2 {
		t.Fatalf("the cycle must still scan every container, got %d results", len(results))
	}
	for _, r := range results {
		if !r.HasUpdate() {
			t.Errorf("%s: scan lost its update (history must stay correct)", r.Container.Name)
		}
	}
}

func TestRunScanCycle_ApplyOnlyTagMismatchAppliesNothing(t *testing.T) {
	f, _ := api.ParseScanFilter([]string{"registry.example.com/acme/sonarr:9.9.9"})
	pulled, _ := runTwoUpdates(t, &f)
	if len(pulled) != 0 {
		t.Fatalf("tag mismatch must apply nothing, pulled %v", pulled)
	}
}

func TestApplyOnlyForNilIsNil(t *testing.T) {
	if applyOnlyFor(nil) != nil {
		t.Fatal("no filter must yield no predicate (today's behaviour)")
	}
}

func TestTryRunFilteredSharesTheCycleLock(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	var got *api.ScanFilter
	scans := serializeScans(func(_ context.Context, only *api.ScanFilter) error {
		got = only
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return nil
	})
	f, _ := api.ParseScanFilter([]string{"registry.example.com/acme/sonarr"})
	done := make(chan error, 1)
	go func() { done <- scans.TryRunFiltered(context.Background(), f) }()
	<-started
	if !scans.Running() {
		t.Fatal("Running must report the held cycle lock")
	}
	if err := scans.TryRun(context.Background()); err != errScanRunning {
		t.Fatalf("a manual trigger during a filtered cycle must be refused, got %v", err)
	}
	if err := scans.TryRunFiltered(context.Background(), f); err != errScanRunning {
		t.Fatalf("a second filtered trigger must be refused, got %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if scans.Running() {
		t.Fatal("Running must be false once the cycle ends")
	}
	if got == nil || len(got.Selectors) != 1 {
		t.Fatalf("filter not threaded to the job: %+v", got)
	}
}
