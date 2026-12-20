package main

import (
	"context"
	"encoding/json"
	"strings"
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

type peerSpec struct {
	name     string
	labels   map[string]string
	state    string
	noUpdate bool // registry digest equals the running one
	exclude  bool // listed in exclude.containers
}

// runPeers scans the given containers (each on registry.example.com/acme/<name>:1),
// pins every update, and applies with only = the selector (nil: full cycle).
func runPeers(t *testing.T, specs []peerSpec, only *api.ScanFilter) (pulled []string, res scanCycleResult) {
	t.Helper()
	st, _ := store.Open(t.TempDir())
	fd := &fakeDocker{images: map[string]*docker.ImageInspect{}}
	fr := &fakeRegistry{digests: map[string]string{}}
	stub := &stubUpdaterDocker{startupHealth: docker.HealthHealthy, containers: map[string]*docker.ContainerInspect{}}
	for _, s := range specs {
		img := "registry.example.com/acme/" + s.name + ":1"
		imgID := "sha256:l" + s.name
		fd.containers = append(fd.containers, docker.Container{ID: "id-" + s.name, Name: s.name, Image: img, ImageID: imgID, State: s.state, Labels: s.labels})
		old := "sha256:old" + s.name
		fd.images[imgID] = &docker.ImageInspect{RepoDigests: []string{"registry.example.com/acme/" + s.name + "@" + old}}
		fr.digests[img] = "sha256:new" + s.name
		if s.noUpdate {
			fr.digests[img] = old
		}
		stub.containers["id-"+s.name] = &docker.ContainerInspect{
			ID: "id-" + s.name, Name: "/" + s.name, Image: "sha256:old", ImageRef: img, Running: true,
			Config:          json.RawMessage(`{"Image":"` + img + `"}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{"n":{}}}`),
		}
	}
	pinAll(t, st, fd, fr)
	upd := &updater.Updater{Docker: stub, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	cfg := config.Defaults()
	cfg.Snapshots.Backend = "none"
	for _, s := range specs {
		if s.exclude {
			cfg.Exclude.Containers = append(cfg.Exclude.Containers, s.name)
		}
	}
	cfg.Snapshots.AllowApplyWithoutBackend = true
	res, err := runScanCycle(context.Background(), scanCycleConfig{
		Scanner:   &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg},
		Store:     st,
		Updater:   upd,
		Apply:     true,
		Gate:      scanGate(),
		ApplyOnly: applyOnlyFor(only),
		Now:       time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	stub.pullMu.Lock()
	defer stub.pullMu.Unlock()
	return append([]string(nil), stub.pullOrder...), res
}

func onlyApp(t *testing.T) *api.ScanFilter {
	t.Helper()
	f, err := api.ParseScanFilter([]string{"registry.example.com/acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	return &f
}

func proj(extra map[string]string) map[string]string {
	l := map[string]string{"com.docker.compose.project": "media"}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func wantSkipped(t *testing.T, pulled []string, res scanCycleResult, name, peer string) {
	t.Helper()
	if len(pulled) != 0 {
		t.Fatalf("nothing may be pulled, got %v", pulled)
	}
	oc := res.Applies[name]
	if !oc.StackSkipped || oc.StackPeer != peer {
		t.Fatalf("%s must be stack-skipped behind %s, got %+v", name, peer, oc)
	}
}

// Review H1: a per-image trigger must not apply the selected container around
// an unselected compose peer whose update could hold (gate, labels, snapshot).
func TestApplyOnly_UnselectedProjectPeerHoldsSelected(t *testing.T) {
	pulled, res := runPeers(t, []peerSpec{
		{name: "app", labels: proj(nil)},
		{name: "db", labels: proj(nil)},
	}, onlyApp(t))
	wantSkipped(t, pulled, res, "app", "db")
	if _, ok := res.Applies["db"]; ok {
		t.Fatal("the unselected peer must get no outcome (never evaluated)")
	}
}

func TestApplyOnly_UnselectedDependencyHoldsSelected(t *testing.T) {
	pulled, res := runPeers(t, []peerSpec{
		{name: "app", labels: map[string]string{"bulwark.depends-on": "db"}},
		{name: "db", labels: map[string]string{}},
	}, onlyApp(t))
	wantSkipped(t, pulled, res, "app", "db")
}

func TestApplyOnly_UnselectedDependentHoldsSelected(t *testing.T) {
	pulled, res := runPeers(t, []peerSpec{
		{name: "app", labels: map[string]string{}},
		{name: "db", labels: map[string]string{"bulwark.depends-on": "app"}},
	}, onlyApp(t))
	wantSkipped(t, pulled, res, "app", "db")
}

// A peer with no update cannot hold anything: the selected one applies.
func TestApplyOnly_PeerWithoutUpdateDoesNotHold(t *testing.T) {
	pulled, res := runPeers(t, []peerSpec{
		{name: "app", labels: proj(nil)},
		{name: "db", labels: proj(nil), noUpdate: true},
	}, onlyApp(t))
	if len(pulled) != 1 || !strings.Contains(pulled[0], "app") || !res.Applies["app"].Success {
		t.Fatalf("app must apply, pulled %v applies %+v", pulled, res.Applies)
	}
}

// Review M2: with include_restarting=false a crash-looping peer is skipped by
// the scanner but must still hold its compose project...
func TestRestartingPeerHoldsProject(t *testing.T) {
	for name, only := range map[string]*api.ScanFilter{"full cycle": nil, "per-image": onlyApp(t)} {
		t.Run(name, func(t *testing.T) {
			pulled, res := runPeers(t, []peerSpec{
				{name: "app", labels: proj(nil)},
				{name: "db", labels: proj(nil), state: scanner.StateRestarting},
			}, only)
			wantSkipped(t, pulled, res, "app", "db")
		})
	}
}

// ...and its bulwark.depends-on dependents.
func TestRestartingDependencyHoldsDependent(t *testing.T) {
	pulled, res := runPeers(t, []peerSpec{
		{name: "app", labels: map[string]string{"bulwark.depends-on": "db"}},
		{name: "db", labels: map[string]string{}, state: scanner.StateRestarting},
	}, nil)
	wantSkipped(t, pulled, res, "app", "db")
}

// An excluded restarting peer is skipped for its exclusion, not for restarting,
// so it must NOT hold its stack.
func TestExcludedRestartingPeerDoesNotHoldProject(t *testing.T) {
	pulled, res := runPeers(t, []peerSpec{
		{name: "app", labels: proj(nil)},
		{name: "db", labels: proj(nil), state: scanner.StateRestarting, exclude: true},
	}, nil)
	if oc := res.Applies["app"]; oc.StackSkipped {
		t.Fatalf("app must not be stack-skipped behind an excluded peer: %+v", oc)
	}
	if len(pulled) == 0 {
		t.Fatal("app should have been applied")
	}
}
