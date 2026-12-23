package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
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
	stub.trackCreates = true
	// dependent scanned first: the apply order is the scan order
	results := []scanner.Result{ndResult("d-id", "side", "container:p-id"), ndResult("p-id", "parent", "default")}
	return results, stub
}

func ndUpdater(stub *stubUpdaterDocker) *updater.Updater {
	return &updater.Updater{Docker: stub, Logger: slog.Default(), HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
}

func TestApplyPhase_ParentFirstThenDependentOnNewID(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	results = []scanner.Result{results[1], results[0]} // parent scanned first
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	if !out["parent"].Success || !out["side"].Success {
		t.Fatalf("outcomes: parent %+v, side %+v", out["parent"], out["side"])
	}
	if got := out["parent"].Dependents; len(got) != 1 || got[0].NewID != "new-side" {
		t.Fatalf("parent dependents = %+v", got)
	}
	if len(stub.pullOrder) != 2 || !strings.Contains(stub.pullOrder[0], "parent") {
		t.Errorf("pull order = %v, want the scan order (parent first)", stub.pullOrder)
	}
	// the dependent's own update ran against the container created for it
	stub.inspectMu.Lock()
	late := false
	for _, id := range stub.inspectIDs {
		late = late || id == "new-side"
	}
	stub.inspectMu.Unlock()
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

// A dependent scanned before its parent is updated first, as ordered; the
// parent's update then lists fresh and re-points the container it finds.
func TestApplyPhase_DependentFirstThenParentRepointsNewContainer(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase() // dependent first
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	if !out["parent"].Success || !out["side"].Success {
		t.Fatalf("outcomes: parent %+v, side %+v", out["parent"], out["side"])
	}
	if len(stub.pullOrder) != 2 || !strings.Contains(stub.pullOrder[0], "side") {
		t.Errorf("pull order = %v, want the scan order (dependent first)", stub.pullOrder)
	}
	deps := out["parent"].Dependents
	if len(deps) != 1 || deps[0].OldID != "new-side" {
		t.Errorf("parent must re-point the dependent's new container, got %+v", deps)
	}
}

// The reorder that moved dependents after their parent broke compose
// depends_on: bweb depends_on bdep, which shares aparent's network.
func TestApplyPhase_ComposeDependsOnOrderPreserved(t *testing.T) {
	st := openStore(t)
	web := ndResult("w-id", "bweb", "bridge")
	dep := ndResult("d-id", "bdep", "container:a-id")
	par := ndResult("a-id", "aparent", "default")
	for _, r := range []*scanner.Result{&web, &dep, &par} {
		r.Container.Labels = map[string]string{"com.docker.compose.project": "p", "com.docker.compose.service": r.Container.Name}
	}
	web.Container.Labels["com.docker.compose.depends_on"] = "bdep:service_started:false"
	results := []scanner.Result{web, par, dep}
	if got := names(scanner.SortByDependencies(results, slog.Default())); got != "aparent,bdep,bweb" {
		t.Fatalf("sorted order = %s", got)
	}
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"w-id": sampleUpdaterInspect("w-id", "bweb", "example.com/bweb:1"),
			"d-id": sampleUpdaterInspect("d-id", "bdep", "example.com/bdep:1"),
			"a-id": sampleUpdaterInspect("a-id", "aparent", "example.com/aparent:1"),
		},
		running: []docker.Container{
			{ID: "w-id", Name: "bweb", NetworkMode: "bridge"},
			{ID: "a-id", Name: "aparent", NetworkMode: "default"},
			{ID: "d-id", Name: "bdep", NetworkMode: "container:a-id"},
		},
		trackCreates: true,
		imageIDs:     map[string]string{"example.com/bdep:1": "sha256:old"},
		createdAs: map[string]*docker.ContainerInspect{
			"bdep": sampleUpdaterInspect("x", "bdep", "example.com/bdep:1"),
		},
	}
	stub.containers["d-id"].HostConfig = []byte(`{"NetworkMode":"container:a-id"}`)
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	for _, n := range []string{"bweb", "bdep", "aparent"} {
		if !out[n].Success {
			t.Fatalf("%s: %+v", n, out[n])
		}
	}
	want := []string{"aparent", "bdep", "bweb"}
	if len(stub.pullOrder) != 3 {
		t.Fatalf("pull order = %v", stub.pullOrder)
	}
	for i, w := range want {
		if !strings.Contains(stub.pullOrder[i], w) {
			t.Errorf("pull order = %v, want %v", stub.pullOrder, want)
			break
		}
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
	if rec, _ := st.LookupFailedDigest("sha256:new"); rec != nil {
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
	results = []scanner.Result{results[1], results[0]}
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

func TestDependentsHoldReason_OwnContainerIsNotADependentsHold(t *testing.T) {
	own := fmt.Errorf("%w: %w; update it by hand", updater.ErrDependentsUnverifiable, updater.ErrOwnNetnsParent)
	got := dependentsHoldReason(own)
	if strings.HasPrefix(got, "shared-network dependents:") || !strings.Contains(got, "bulwark's own container") || !strings.Contains(got, "by hand") {
		t.Errorf("own-container reason = %q", got)
	}
	other := fmt.Errorf("%w: x is a leftover", updater.ErrDependentsUnverifiable)
	if got := dependentsHoldReason(other); !strings.HasPrefix(got, "shared-network dependents: ") {
		t.Errorf("reason = %q", got)
	}
}

func TestApplyOne_LeftoverOldDependentWarnedInAudit(t *testing.T) {
	st := openStore(t)
	results, stub := ndPhase()
	results = results[1:] // only the parent has an update
	stub.failRemoveID = "d-id"
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, ndUpdater(stub), st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if !out["parent"].Success {
		t.Fatalf("parent: %+v", out["parent"])
	}
	events, err := st.ReadAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Container == "parent" && e.Action == store.ActionApplied && strings.Contains(e.Detail, "remove side-bulwark-old by hand") {
			found = true
		}
	}
	if !found {
		t.Errorf("no applied audit event warns about the leftover: %+v", events)
	}
}
