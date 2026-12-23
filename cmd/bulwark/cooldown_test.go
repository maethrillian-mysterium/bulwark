package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func deferred(r scanner.Result) scanner.Result {
	r.CooldownReason = "image first seen 2026-05-01T09:00:00Z, younger than the 72h0m0s cooldown; eligible after 2026-05-04T09:00:00Z"
	r.CooldownUntil = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	return r
}

// A deferred SAFE update that would otherwise apply (verified signature) is
// not applied, and the verify gate is never evaluated for it.
func TestCooldown_DeferredUpdateIsNotAppliedNorVerified(t *testing.T) {
	st := openStore(t)
	gate := signingGate(true)
	stub := u10eStub(docker.HealthHealthy)
	r := deferred(u10eResult(types.RiskSafe))
	out := applyEligibleUpdates(context.Background(), []scanner.Result{r}, u10eUpdater(stub), st, nil, quietLogger(), gate, api.NewMetrics(), nil)
	if len(out) != 0 || atomic.LoadInt32(&stub.pulls) != 0 {
		t.Fatalf("deferred update must not apply or produce an outcome: out=%+v pulls=%d", out, stub.pulls)
	}
	if fv := gate.Signature.(*verify.FakeSignatureVerifier); len(fv.Calls) != 0 {
		t.Fatalf("signature gate evaluated for a deferred update: %v", fv.Calls)
	}
	if vs := gate.Vulns.(*faultyVulnSource); len(vs.calls) != 0 {
		t.Fatalf("vulnerability gate evaluated for a deferred update: %v", vs.calls)
	}
	// Same result in dry-run: nothing is listed as would-apply.
	dry := applyEligibleDryRun(context.Background(), []scanner.Result{r}, u10eUpdater(stub), st, quietLogger(), signingGate(true), nil)
	if len(dry) != 0 {
		t.Fatalf("dry-run must not list a deferred update: %+v", dry)
	}
}

// A human approval of the exact digest bypasses the cooldown.
func TestCooldown_ApprovedDeferredUpdateProceeds(t *testing.T) {
	st := openStore(t)
	r := deferred(u10eResult(types.RiskSafe))
	pinResults(t, st, []scanner.Result{r})
	stub := u10eStub(docker.HealthHealthy)
	out := applyEligibleUpdates(context.Background(), []scanner.Result{r}, u10eUpdater(stub), st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["sonarr"].Success {
		t.Fatalf("approved digest must apply despite the cooldown: %+v", out)
	}
}

// A deferred container is not a hold: its compose peer still applies.
func TestCooldown_DeferredContainerDoesNotStackSkipPeer(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	for i := range results {
		if results[i].Container.Name == "app" {
			results[i] = deferred(results[i])
		}
	}
	pinResults(t, st, []scanner.Result{results[1]}) // db pinned; app is deferred and unpinned
	out := applyEligibleUpdates(context.Background(), results, u10eUpdater(stub), st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if _, ok := out["app"]; ok {
		t.Fatalf("deferred app must have no outcome: %+v", out["app"])
	}
	if oc := out["db"]; !oc.Success || oc.StackSkipped {
		t.Fatalf("db must apply, got %+v", oc)
	}
}

// End to end through scan --apply: a young digest is deferred and recorded in
// the data dir; once the clock passes the cooldown the same update applies.
func TestCooldown_ScanApplyDefersThenApplies(t *testing.T) {
	st := openStore(t)
	cfgPath := filepath.Join(t.TempDir(), "bulwark.yaml")
	yml := "snapshots:\n  backend: none\n  allow_apply_without_backend: true\ncooldown:\n  min_age: 72h\n"
	if err := os.WriteFile(cfgPath, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	stub := u10eStub(docker.HealthHealthy)
	deps, _ := minimalScanFixture(t, st, t0)
	deps.Notifiers = []notifier.Notifier{&recordingNotifier{name: "test", min: types.RiskSafe}}
	deps.Updater = u10eUpdater(stub)
	deps.Gate = signingGate(true)
	// minimalScanFixture's container id is c1; the stub knows old-id.
	fd := deps.Docker.(*fakeDocker)
	fd.containers[0].ID = "old-id"
	args := []string{"--no-fetch-notes", "--no-color", "--apply", "--config", cfgPath}

	run := func(at time.Time) {
		t.Helper()
		deps.Now = func() time.Time { return at }
		var so, se bytes.Buffer
		if err := cmdScanWith(args, &so, &se, deps); err != nil {
			t.Fatalf("scan: %v\n%s", err, se.String())
		}
	}
	run(t0)
	if got := atomic.LoadInt32(&stub.pulls); got != 0 {
		t.Fatalf("young digest must be deferred, pulls = %d", got)
	}
	run(t0.Add(71 * time.Hour))
	if got := atomic.LoadInt32(&stub.pulls); got != 0 {
		t.Fatalf("still inside the cooldown, pulls = %d", got)
	}
	run(t0.Add(73 * time.Hour))
	if got := atomic.LoadInt32(&stub.pulls); got != 1 {
		t.Fatalf("old enough digest must apply, pulls = %d", got)
	}
}
