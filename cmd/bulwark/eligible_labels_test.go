package main

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// A pinned SAFE update on a container with unusable bulwark.* labels must
// never be auto-applied: it is reported as held, and nothing is pulled.
func TestApplyEligibleUpdates_LabelProblemsHold(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results = results[:1] // app only
	results[0].Container.Labels = map[string]string{}
	results[0].LabelProblems = []string{"bulwark.typo is not a recognized label"}
	pinResults(t, st, results)
	upd := &updater.Updater{Docker: stub}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if oc := out["app"]; !oc.Blocked || oc.Success {
		t.Fatalf("container with label problems must be held, got %+v", oc)
	}
	if len(stub.pullOrder) != 0 {
		t.Fatalf("held container pulled: %v", stub.pullOrder)
	}
}

// A BREAKING update with label problems is not an apply candidate at all:
// no hold is reported and its stack is not held.
func TestApplyEligibleUpdates_LabelProblemsOnBreakingNotAHold(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results[0].Assessment = &types.RiskAssessment{Level: types.RiskBreaking}
	results[0].LabelProblems = []string{"bulwark.typo is not a recognized label"}
	pinResults(t, st, results)
	upd := &updater.Updater{Docker: stub}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if _, ok := out["app"]; ok {
		t.Fatalf("BREAKING app must have no apply outcome, got %+v", out["app"])
	}
	if oc := out["db"]; !oc.Success {
		t.Fatalf("db must apply when its peer only waits for review, got %+v", oc)
	}
}

func hex64(c string) string {
	out := ""
	for len(out) < 64 {
		out += c
	}
	return out
}

// pinAll approves (pins) every pending digest the fake registry serves for the
// fake Docker containers, the way a human would with `queue approve`. Under
// decision C an unsigned SAFE update only auto-applies once pinned.
func pinAll(t *testing.T, st *store.Store, fd *fakeDocker, fr *fakeRegistry) {
	t.Helper()
	for _, c := range fd.containers {
		d, ok := fr.digests[c.Image]
		if !ok {
			continue
		}
		if err := st.RecordDecision(store.ApprovalRecord{
			ApprovalKey: store.ApprovalKey{ContainerID: c.Name, RegistryDigest: d},
			Decision:    store.DecisionApproved,
			DecidedAt:   time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// pinResults approves (pins) every scan result's digest, keyed by container
// name like `queue approve` does.
func pinResults(t *testing.T, st *store.Store, results []scanner.Result) {
	t.Helper()
	for _, r := range results {
		if r.RegistryDigest == "" {
			continue // nothing to pin (skipped or unresolved)
		}
		if err := st.RecordDecision(store.ApprovalRecord{
			ApprovalKey: store.ApprovalKey{ContainerID: r.Container.Name, RegistryDigest: r.RegistryDigest},
			Decision:    store.DecisionApproved,
			DecidedAt:   time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// scanGate is a trust gate that runs a blocking vulnerability scan with a
// clean result: the minimum under decision C for anything to auto-apply.
func scanGate() *verify.Gate {
	return &verify.Gate{
		Policy: verify.Policy{Enabled: true, Vuln: verify.VulnPolicy{Mode: verify.ModeBlock, BlockThreshold: cve.SeverityHigh}},
		Vulns:  &faultyVulnSource{},
	}
}
