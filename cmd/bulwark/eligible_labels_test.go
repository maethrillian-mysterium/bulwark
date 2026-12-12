package main

import (
	"context"
	"log/slog"
	"testing"

	"github.com/ranklancer/bulwark/internal/api"
	"github.com/ranklancer/bulwark/internal/updater"
	"github.com/ranklancer/bulwark/pkg/types"
)

// A SAFE update on a container with unusable bulwark.* labels must never be
// auto-applied: it is reported as held, and nothing is pulled.
func TestApplyEligibleUpdates_LabelProblemsHold(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results = results[:1] // app only
	results[0].Container.Labels = map[string]string{}
	results[0].LabelProblems = []string{"bulwark.typo is not a recognized label"}
	upd := &updater.Updater{Docker: stub}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), nil, api.NewMetrics(), nil)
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
	upd := &updater.Updater{Docker: stub}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), nil, api.NewMetrics(), nil)
	if _, ok := out["app"]; ok {
		t.Fatalf("BREAKING app must have no apply outcome, got %+v", out["app"])
	}
	if oc := out["db"]; !oc.Success {
		t.Fatalf("db must apply when its peer only waits for review, got %+v", oc)
	}
}
