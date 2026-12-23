package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// stackFixture is a compose project "media": db, and app depending on db,
// both with a SAFE update. appLabels are added to app's labels.
func stackFixture(appLabels map[string]string) ([]scanner.Result, *stubUpdaterDocker) {
	mk := func(id, name string, extra map[string]string) scanner.Result {
		labels := map[string]string{
			"com.docker.compose.project": "media",
			"com.docker.compose.service": name,
		}
		for k, v := range extra {
			labels[k] = v
		}
		ref, _ := registry.Parse("example.com/" + name + ":1")
		return scanner.Result{
			Container:      docker.Container{ID: id, Name: name, Image: "example.com/" + name + ":1", Labels: labels},
			Reference:      ref,
			LocalDigest:    "sha256:old",
			RegistryDigest: "sha256:new",
			Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
		}
	}
	app := map[string]string{"com.docker.compose.depends_on": "db:service_started:true"}
	for k, v := range appLabels {
		app[k] = v
	}
	// app first in scan order; dependency order puts db first.
	results := []scanner.Result{mk("app-id", "app", app), mk("db-id", "db", nil)}
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"app-id": sampleUpdaterInspect("app-id", "app", "example.com/app:1"),
			"db-id":  sampleUpdaterInspect("db-id", "db", "example.com/db:1"),
		},
	}
	return results, stub
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	return st
}

// A held app holds its whole compose project, including db, which comes
// FIRST in dependency order and so used to be applied before app was held.
func TestApplyEligibleUpdates_HeldPeerHoldsComposeStack(t *testing.T) {
	st := openStore(t)
	// A snapshot request with no backend active is a snapshot hold.
	results, stub := stackFixture(map[string]string{"bulwark.snapshot.dataset": "tank/app"})
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)

	if oc := out["app"]; !oc.Blocked || !strings.HasPrefix(oc.HoldReason, "snapshot hold: ") {
		t.Fatalf("app must be held, got %+v", oc)
	}
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || oc.Success {
		t.Fatalf("db must be stack-skipped behind held app, got %+v", oc)
	}
	if len(stub.pullOrder) != 0 {
		t.Fatalf("nothing in a held stack may be pulled, pulled %v", stub.pullOrder)
	}
	found := false
	for _, d := range auditDetails(t, st) {
		if strings.Contains(d, `peer "app" was held`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no stack-skip audit naming the held peer: %v", auditDetails(t, st))
	}
}

// Unusable bulwark.* labels hold the container and its compose project.
func TestApplyEligibleUpdates_LabelProblemHoldsComposeStack(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results[0].LabelProblems = []string{"bulwark.risk: unknown value"}
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if oc := out["app"]; !oc.Blocked || !strings.Contains(oc.HoldReason, "unusable bulwark.* labels") {
		t.Fatalf("app with label problems must be reported held, got %+v", oc)
	}
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("db must be stack-skipped behind app's label hold, got %+v", oc)
	}
	if len(stub.pullOrder) != 0 {
		t.Fatalf("nothing in a held stack may be pulled, pulled %v", stub.pullOrder)
	}
}

// A hold in one project does not touch another project or a standalone
// container.
func TestApplyEligibleUpdates_HoldStaysInItsStack(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(map[string]string{"bulwark.snapshot.dataset": "tank/app"})
	results = append(results, scanner.Result{
		Container:      docker.Container{ID: "solo-id", Name: "solo", Image: "example.com/solo:1", Labels: map[string]string{}},
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
	})
	stub.containers["solo-id"] = sampleUpdaterInspect("solo-id", "solo", "example.com/solo:1")
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if oc := out["solo"]; !oc.Success {
		t.Fatalf("standalone container must still apply, got %+v", oc)
	}
}

// Dry-run runs the same holds: a held container is reported held, its
// stack peer stack-skipped, and neither as "would apply".
func TestApplyEligibleDryRun_ReportsHoldsNotWouldApply(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(map[string]string{"bulwark.snapshot.dataset": "tank/app"})
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleDryRun(context.Background(), results, upd, st, slog.Default(), scanGate(), nil)
	if oc := out["app"]; oc.Success || !oc.Blocked {
		t.Fatalf("dry-run must report app held, got %+v", oc)
	}
	if oc := out["db"]; oc.Success || !oc.StackSkipped {
		t.Fatalf("dry-run must report db stack-skipped, got %+v", oc)
	}
	if stub.pulls+stub.stops+stub.creates != 0 {
		t.Fatalf("dry-run touched containers: pulls=%d stops=%d creates=%d", stub.pulls, stub.stops, stub.creates)
	}
	events, err := st.ReadAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("dry-run holds must be audited")
	}
	for _, e := range events {
		if e.Action == store.ActionDecisionRecorded {
			continue // the test's own pins
		}
		if !strings.HasPrefix(e.Detail, "dry-run") {
			t.Errorf("dry-run audit not marked: %+v", e)
		}
		if e.Action == store.ActionApplied {
			t.Errorf("dry-run recorded a would-apply for a held stack: %+v", e)
		}
	}
}

// Dry-run of an auto-snapshot container runs the real inference: a shared
// dataset is reported as held, an exclusive one as would-apply.
func TestApplyEligibleDryRun_AutoSnapshotInference(t *testing.T) {
	st := openStore(t)
	results, stub, upd, fr := autoFixture(t)
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	out := applyEligibleDryRun(context.Background(), results, upd, st, slog.Default(), scanGate(), nil)
	if oc := out["sonarr"]; !oc.Success {
		t.Fatalf("exclusive dataset: dry-run must report would-apply, got %+v", oc)
	}
	stub.containers["radarr-id"] = sampleUpdaterInspect("radarr-id", "radarr", "example.com/radarr:1")
	stub.containers["radarr-id"].HostConfig = []byte(`{"Binds":["/mnt/tank/apps/radarr:/config"]}`)
	stub.running = append(stub.running, docker.Container{ID: "radarr-id", Name: "radarr"})
	out = applyEligibleDryRun(context.Background(), results, upd, st, slog.Default(), scanGate(), nil)
	if oc := out["sonarr"]; oc.Success || !oc.Blocked || !strings.Contains(oc.HoldReason, detect.ErrSharedTarget.Error()) {
		t.Fatalf("shared dataset: dry-run must report held, got %+v", oc)
	}
	if len(fr.Calls()) != 0 || stub.pulls != 0 {
		t.Fatalf("dry-run must not snapshot or pull: zfs=%v pulls=%d", fr.Calls(), stub.pulls)
	}
}

// newApplyUpdater is what both `run --apply` and `scan --apply` build: it
// must carry the host mount table, or every bulwark.snapshot.auto
// container is held.
func TestNewApplyUpdater_LoadsMountTable(t *testing.T) {
	want := detect.NewMountTable(nil)
	prev := loadMountTable
	loadMountTable = func() (*detect.MountTable, error) { return want, nil }
	t.Cleanup(func() { loadMountTable = prev })

	u, err := newApplyUpdater(&docker.Client{}, snapshot.NewZFS(snapshot.NewFakeRunner()), nil, "", 120*time.Second, false, slog.Default())
	if err != nil {
		t.Fatalf("newApplyUpdater: %v", err)
	}
	if u.MountTable != want {
		t.Fatal("newApplyUpdater did not wire the host mount table")
	}
}

// A mount table that cannot load leaves it nil (auto-snapshot containers
// are then held) without failing startup.
func TestNewApplyUpdater_MountTableErrorIsNotFatal(t *testing.T) {
	prev := loadMountTable
	loadMountTable = func() (*detect.MountTable, error) { return nil, errors.New("no /proc") }
	t.Cleanup(func() { loadMountTable = prev })

	u, err := newApplyUpdater(&docker.Client{}, nil, nil, "", 120*time.Second, false, slog.Default())
	if err != nil || u == nil || u.MountTable != nil {
		t.Fatalf("got u=%v err=%v, want an updater with no mount table", u, err)
	}
}

// refSigVerifier fails the signature axis only for refs containing bad.
type refSigVerifier struct{ bad string }

func (v refSigVerifier) Verify(_ context.Context, ref string, _ verify.SignaturePolicy) verify.SignatureResult {
	return verify.SignatureResult{Evaluated: true, Verified: !strings.Contains(ref, v.bad)}
}

func sigGate(mode verify.Mode, bad string) *verify.Gate {
	return &verify.Gate{
		Policy: verify.Policy{
			Enabled:   true,
			Signature: verify.SignaturePolicy{Mode: mode, Identities: []verify.Identity{{SANRegexp: ".*"}}},
			Vuln:      verify.VulnPolicy{Mode: verify.ModeBlock, BlockThreshold: cve.SeverityHigh},
		},
		Signature: refSigVerifier{bad: bad},
		Vulns:     &faultyVulnSource{},
	}
}

// refVulnSource reports a HIGH vulnerability only for refs containing bad.
type refVulnSource struct{ bad string }

func (v refVulnSource) Vulns(_ context.Context, ref string) ([]cve.Vuln, error) {
	if strings.Contains(ref, v.bad) {
		return []cve.Vuln{{ID: "CVE-2026-0002", Severity: cve.SeverityHigh}}, nil
	}
	return nil, nil
}

// vulnGate blocks refs containing bad on the vulnerability axis.
func vulnGate(bad string) *verify.Gate {
	return &verify.Gate{
		Policy: verify.Policy{Enabled: true, Vuln: verify.VulnPolicy{Mode: verify.ModeBlock, BlockThreshold: cve.SeverityHigh}},
		Vulns:  refVulnSource{bad: bad},
	}
}

// A trust-gate block on app holds db too, though db comes first in
// dependency order.
func TestApplyEligibleUpdates_TrustGateBlockHoldsComposeStack(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), vulnGate("app"), api.NewMetrics(), nil)
	if oc := out["app"]; !oc.Blocked {
		t.Fatalf("app must be blocked by the gate, got %+v", oc)
	}
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("db must be stack-skipped behind blocked app, got %+v", oc)
	}
	if len(stub.pullOrder) != 0 {
		t.Fatalf("nothing in a held stack may be pulled, pulled %v", stub.pullOrder)
	}
}

// A refused snapshot dataset (argument-like value from an old dashboard
// override) is a hold of the container and its whole stack.
func TestApplyEligibleUpdates_RefusedDatasetHoldsComposeStack(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	bad := "-r tank"
	lookup := func(name string) configstore.ContainerOverride {
		if name == "app" {
			return configstore.ContainerOverride{SnapshotDataset: &bad}
		}
		return configstore.ContainerOverride{}
	}
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), lookup)
	if oc := out["app"]; !oc.Blocked || !strings.Contains(oc.HoldReason, "snapshot target refused") {
		t.Fatalf("app must be held, got %+v", oc)
	}
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("db must be stack-skipped, got %+v", oc)
	}
	if len(stub.pullOrder) != 0 {
		t.Fatalf("nothing in a held stack may be pulled, pulled %v", stub.pullOrder)
	}
}

// A warn-mode would-block is recorded only for an update that is attempted:
// db is stack-skipped behind held app, so db gets no would-block record.
func TestApplyEligibleUpdates_ProceedingRecordsOnlyWhenAttempted(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(map[string]string{"bulwark.snapshot.dataset": "tank/app"})
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), sigGate(verify.ModeWarn, "db"), api.NewMetrics(), nil)
	events, err := st.ReadAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Container == "db" && e.Action == store.ActionApplyWouldBlock {
			t.Fatalf("would-block recorded for a stack-skipped update: %+v", e)
		}
	}
	// Without the hold, db is attempted and its would-block is recorded.
	st2 := openStore(t)
	results, stub = stackFixture(nil)
	pinResults(t, st2, results)
	upd = &updater.Updater{Docker: stub, Logger: slog.Default()}
	applyEligibleUpdates(context.Background(), results, upd, st2, nil, slog.Default(), sigGate(verify.ModeWarn, "db"), api.NewMetrics(), nil)
	events, _ = st2.ReadAudit(20)
	found := false
	for _, e := range events {
		if e.Container == "db" && e.Action == store.ActionApplyWouldBlock {
			found = true
		}
	}
	if !found {
		t.Fatalf("attempted update must record its would-block: %+v", events)
	}
}

// The label-problem hold is in the audit trail under the held container.
func TestApplyEligibleUpdates_LabelProblemHoldIsAudited(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results[0].LabelProblems = []string{"bulwark.risk: unknown value"}
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	events, _ := st.ReadAudit(20)
	for _, e := range events {
		if e.Container == "app" && e.Action == store.ActionApplyBlocked && strings.Contains(e.Detail, "unusable bulwark.* labels") {
			return
		}
	}
	t.Fatalf("no apply.blocked audit for app's label hold: %+v", events)
}

// The apply pipeline marks an inferred target so the updater re-checks it:
// a container sharing the dataset that starts during the pull stops the
// update before the snapshot.
func TestApplyEligibleUpdates_InferredTargetRecheckedBeforeSnapshot(t *testing.T) {
	st := openStore(t)
	results, stub, upd, fr := autoFixture(t)
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	stub.containers["radarr-id"] = sampleUpdaterInspect("radarr-id", "radarr", "example.com/radarr:1")
	stub.containers["radarr-id"].HostConfig = []byte(`{"Binds":["/mnt/tank/apps/radarr:/config"]}`)
	stub.runningAfterPull = []docker.Container{{ID: "radarr-id", Name: "radarr"}}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	oc := out["sonarr"]
	if oc.Success || !errors.Is(oc.Err, detect.ErrSharedTarget) {
		t.Fatalf("re-check must refuse the shared dataset, got %+v", oc)
	}
	if len(fr.Calls()) != 0 || stub.stops != 0 {
		t.Fatalf("no snapshot or stop after refusal: zfs=%v stops=%d", fr.Calls(), stub.stops)
	}
}

// An unsigned, unpinned SAFE update stays REVIEW even with a label problem:
// it is not a hold, so its pinned compose peer still applies (U10m: a label
// problem holds only an update that would otherwise auto-apply).
func TestApplyEligibleUpdates_UnsignedLabelProblemIsNotAHold(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results[0].LabelProblems = []string{"bulwark.risk: unknown value"}
	pinResults(t, st, results[1:]) // db pinned; app only SAFE
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), signingGate(false), api.NewMetrics(), nil)
	if oc, ok := out["app"]; ok {
		t.Fatalf("unsigned unpinned app must stay REVIEW with no outcome, got %+v", oc)
	}
	if oc := out["db"]; !oc.Success {
		t.Fatalf("pinned db must apply when its peer only waits for review, got %+v", oc)
	}
	events, _ := st.ReadAudit(20)
	for _, e := range events {
		if e.Action == store.ActionApplyBlocked {
			t.Fatalf("no hold may be recorded: %+v", e)
		}
	}
}
