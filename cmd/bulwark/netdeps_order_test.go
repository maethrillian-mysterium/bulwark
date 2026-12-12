package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/api"
	"github.com/ranklancer/bulwark/internal/docker"
	"github.com/ranklancer/bulwark/internal/registry"
	"github.com/ranklancer/bulwark/internal/scanner"
	"github.com/ranklancer/bulwark/internal/store"
	"github.com/ranklancer/bulwark/internal/updater"
	"github.com/ranklancer/bulwark/pkg/types"
)

func ndResult(id, name, mode string) scanner.Result {
	ref, _ := registry.Parse("example.com/" + name + ":1")
	return scanner.Result{
		Container:      docker.Container{ID: id, Name: name, Image: "example.com/" + name + ":1", Labels: map[string]string{}, NetworkMode: mode},
		Reference:      ref,
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
	}
}

func names(rs []scanner.Result) string {
	var n []string
	for _, r := range rs {
		n = append(n, r.Container.Name)
	}
	return strings.Join(n, ",")
}

func TestOrderNetworkParentsFirst(t *testing.T) {
	in := []scanner.Result{
		ndResult("c-id", "c", "bridge"),
		ndResult("d-id", "side", "container:p-id"),
		ndResult("b-id", "byname", "container:parent"),
		ndResult("p-id", "parent", "default"),
		ndResult("e-id", "e", "container:not-scanned"),
	}
	if got := names(orderNetworkParentsFirst(in)); got != "c,parent,e,side,byname" {
		t.Errorf("order = %s", got)
	}
	plain := []scanner.Result{ndResult("a", "a", "bridge"), ndResult("b", "b", "host")}
	if got := names(orderNetworkParentsFirst(plain)); got != "a,b" {
		t.Errorf("plain order = %s", got)
	}
	cycle := []scanner.Result{ndResult("a", "a", "container:b"), ndResult("b", "b", "container:a")}
	if got := names(orderNetworkParentsFirst(cycle)); got != "a,b" {
		t.Errorf("cycle order = %s", got)
	}
}

func TestNetIDs_Substitute(t *testing.T) {
	n := newNetIDs()
	n.learn("p-id", applyOutcome{NewContainerID: "p2", Dependents: []updater.DependentResult{{Name: "side", OldID: "d-id", NewID: "d2"}}})
	r := n.substitute(ndResult("d-id", "side", "container:p-id"))
	if r.Container.ID != "d2" || r.Container.NetworkMode != "container:p2" {
		t.Errorf("substituted = %+v", r.Container)
	}
	other := n.substitute(ndResult("x", "x", "bridge"))
	if other.Container.ID != "x" || other.Container.NetworkMode != "bridge" {
		t.Errorf("unrelated container changed: %+v", other.Container)
	}
}

// ndPhase builds a stub with parent p-id and dependent d-id (joined to it).
func ndPhase() ([]scanner.Result, *stubUpdaterDocker) {
	dep := sampleUpdaterInspect("d-id", "side", "example.com/side:1")
	dep.HostConfig = []byte(`{"NetworkMode":"container:p-id"}`)
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"p-id": sampleUpdaterInspect("p-id", "parent", "example.com/parent:1"),
			"d-id": dep,
		},
		running: []docker.Container{
			{ID: "p-id", Name: "parent", NetworkMode: "default"},
			{ID: "d-id", Name: "side", NetworkMode: "container:p-id"},
		},
		imageIDs: map[string]string{"example.com/side:1": "sha256:old"},
		createdAs: map[string]*docker.ContainerInspect{
			"side": sampleUpdaterInspect("x", "side", "example.com/side:1"),
		},
	}
	// dependent scanned first: ordering must still put the parent first
	results := []scanner.Result{ndResult("d-id", "side", "container:p-id"), ndResult("p-id", "parent", "default")}
	return results, stub
}

func ndUpdater(stub *stubUpdaterDocker) *updater.Updater {
	return &updater.Updater{Docker: stub, Logger: slog.Default(), HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
}

func TestApplyPhase_ParentFirstThenDependentOnNewID(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	if !out["parent"].Success || !out["side"].Success {
		t.Fatalf("outcomes: parent %+v, side %+v", out["parent"], out["side"])
	}
	if got := out["parent"].Dependents; len(got) != 1 || got[0].NewID != "new-side" {
		t.Fatalf("parent dependents = %+v", got)
	}
	if len(stub.pullOrder) != 2 || !strings.Contains(stub.pullOrder[0], "parent") {
		t.Errorf("pull order = %v, want the parent first", stub.pullOrder)
	}
	// the dependent's own update ran against the container created for it
	stub.inspectMu.Lock()
	defer stub.inspectMu.Unlock()
	late := false
	for _, id := range stub.inspectIDs {
		late = late || id == "new-side"
	}
	if !late {
		t.Errorf("dependent's own update did not use its new ID: %v", stub.inspectIDs)
	}
	found := false
	for _, d := range auditDetails(t, st) {
		found = found || strings.Contains(d, "re-attached shared-network dependents: side")
	}
	if !found {
		t.Errorf("no audit naming re-attached dependents: %v", auditDetails(t, st))
	}
}

func TestApplyPhase_UnverifiableDependentsIsAHoldNotAFailure(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	delete(stub.containers, "d-id") // the dependent cannot be inspected
	results = results[1:]           // only the parent has an update
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	oc := out["parent"]
	if !oc.Blocked || !strings.HasPrefix(oc.HoldReason, "shared-network dependents: ") || oc.Success {
		t.Fatalf("parent must be held, got %+v", oc)
	}
	if !errors.Is(oc.Err, updater.ErrDependentsUnverifiable) {
		t.Errorf("err = %v", oc.Err)
	}
	if rec, _ := st.LookupFailedApply(store.FailedApplyKey{ContainerName: "parent", RegistryDigest: "sha256:new"}); rec != nil {
		t.Errorf("a hold was recorded as a failed apply: %+v", rec)
	}
	if stub.stops != 0 || stub.pulls != 0 {
		t.Errorf("container touched: stops=%d pulls=%d", stub.stops, stub.pulls)
	}
}

func TestApplyPhase_DependentOfFailedParentIsSkipped(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	stub.running = nil // no live dependents: this is about the scan results
	stub.startupHealth = docker.HealthUnhealthy
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	if oc := out["parent"]; oc.Success || !oc.RolledBack {
		t.Fatalf("parent should have rolled back: %+v", oc)
	}
	if oc := out["side"]; !oc.StackSkipped || oc.StackPeer != "parent" || oc.Success {
		t.Fatalf("dependent must be skipped behind its parent: %+v", oc)
	}
	if len(stub.pullOrder) != 1 {
		t.Errorf("only the parent may be pulled, got %v", stub.pullOrder)
	}
}

func TestApplyPhase_DependentOfBlockedParentStillUpdates(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	// A leftover of an interrupted update blocks the parent's pre-flight
	// (nothing touched); the dependent's own update is independent of it.
	stub.running = append(stub.running, docker.Container{ID: "o-id", Name: "side-bulwark-old", NetworkMode: "bridge"})
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	if oc := out["parent"]; !oc.Blocked || oc.Success {
		t.Fatalf("parent must be held: %+v", oc)
	}
	if oc := out["side"]; oc.StackSkipped || !oc.Success {
		t.Fatalf("dependent of a blocked parent must still update: %+v", oc)
	}
}

func TestNetParentSkip_BlockedVsFailed(t *testing.T) {
	rs := []scanner.Result{ndResult("p-id", "parent", "default"), ndResult("d-id", "side", "container:p-id")}
	if _, skip := netParentSkip(rs[1], rs, map[string]applyOutcome{"parent": {Blocked: true}}); skip {
		t.Error("a blocked (untouched) parent must not skip its dependent")
	}
	if _, skip := netParentSkip(rs[1], rs, map[string]applyOutcome{"parent": {RolledBack: true}}); !skip {
		t.Error("a rolled-back parent must skip its dependent")
	}
}

func TestApplyOne_DependentsBlockedAuditedAsBlocked(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	delete(stub.containers, "d-id")
	results = results[1:]
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	var blocked, failed bool
	events, err := st.ReadAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		blocked = blocked || (e.Container == "parent" && e.Action == store.ActionApplyBlocked)
		failed = failed || (e.Container == "parent" && e.Action == store.ActionAppliedFailed)
	}
	if !blocked || failed {
		t.Errorf("blocked=%v failed=%v: a dependents hold must be audited as apply.blocked", blocked, failed)
	}
}

func TestDryRun_BlockedParentReportedAsHeld(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	delete(stub.containers, "d-id")
	results = results[1:]
	pinResults(t, st, results)
	out := applyEligibleDryRun(context.Background(), results, ndUpdater(stub), st, slog.Default(), scanGate(), nil)
	oc := out["parent"]
	if oc.Success || !oc.Blocked || !strings.HasPrefix(oc.HoldReason, "shared-network dependents: ") {
		t.Fatalf("dry-run must report the parent as held, got %+v", oc)
	}
	if stub.stops != 0 || stub.pulls != 0 {
		t.Errorf("dry-run touched containers: stops=%d pulls=%d", stub.stops, stub.pulls)
	}
}
