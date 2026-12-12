package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ranklancer/bulwark/internal/api"
	"github.com/ranklancer/bulwark/internal/scanner"
	"github.com/ranklancer/bulwark/internal/store"
	"github.com/ranklancer/bulwark/internal/updater"
	"github.com/ranklancer/bulwark/internal/verify"
)

// U10o: a container held at its last evaluation keeps holding its stack on a
// cycle where its own scan errors. A check that cannot run never releases a
// hold (fail closed).

// erroredApp turns stackFixture's app into a container whose scan errored:
// no candidate, no assessment.
func erroredApp(results []scanner.Result) []scanner.Result {
	out := append([]scanner.Result(nil), results...)
	out[0].Err = errors.New("registry resolve: 503")
	out[0].RegistryDigest = ""
	out[0].Assessment = nil
	return out
}

// holdThenError runs one real cycle that holds app (arranged by gate and
// labels), then a second cycle where app's scan errors and db's update is
// still eligible, and returns the second cycle's outcomes and pulls.
func holdThenError(t *testing.T, st *store.Store, appLabels map[string]string, first *verify.Gate) (map[string]applyOutcome, []string) {
	t.Helper()
	results, stub := stackFixture(appLabels)
	pinResults(t, st, results)
	upd := &updater.Updater{Docker: stub, Logger: quietLogger()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), first, api.NewMetrics(), nil)
	if oc := out["app"]; !oc.Blocked {
		t.Fatalf("cycle 1: app must be held, got %+v", out)
	}
	if oc := out["db"]; !oc.StackSkipped {
		t.Fatalf("cycle 1: db must be stack-skipped, got %+v", out)
	}
	results2, stub2 := stackFixture(appLabels)
	results2 = erroredApp(results2)
	upd2 := &updater.Updater{Docker: stub2, Logger: quietLogger()}
	out2 := applyEligibleUpdates(context.Background(), results2, upd2, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	return out2, stub2.pullOrder
}

func TestU10o_ErroredScanKeepsNonFailureHold(t *testing.T) {
	cases := map[string]struct {
		labels map[string]string
		gate   *verify.Gate
	}{
		"trust-gate block": {nil, vulnGate("app")},
		// A snapshot request with no backend active is a snapshot hold.
		"snapshot hold": {map[string]string{"bulwark.snapshot.dataset": "tank/app"}, scanGate()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			out, pulls := holdThenError(t, st, tc.labels, tc.gate)
			if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || oc.Success {
				t.Fatalf("db must stay stack-skipped behind app, whose scan errored, got %+v", out)
			}
			if len(pulls) != 0 {
				t.Fatalf("nothing in a held stack may be pulled, pulled %v", pulls)
			}
			// The urgent-only subset outside the window carries app along.
			results, _ := stackFixture(tc.labels)
			results = erroredApp(results)
			if sub := withFailedHolds(results[1:], results, st, scanGate()); len(sub) != 2 {
				t.Fatalf("the urgent subset must carry the held app along, got %d", len(sub))
			}
		})
	}
}

// A depends-on dependent outside any compose project is held too.
func TestU10o_ErroredScanHoldKeepsDependsOnDependent(t *testing.T) {
	st := openStore(t)
	strip := func(rs []scanner.Result) {
		for i := range rs {
			delete(rs[i].Container.Labels, "com.docker.compose.project")
			delete(rs[i].Container.Labels, "com.docker.compose.depends_on")
		}
		rs[1].Dependencies = []string{"app"} // db depends on app
	}
	results, stub := stackFixture(nil)
	strip(results)
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	if !out["app"].Blocked {
		t.Fatalf("cycle 1: app must be held, got %+v", out)
	}
	results2, stub2 := stackFixture(nil)
	strip(results2)
	results2 = erroredApp(results2)
	out2 := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out2["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("db depends on app and must be skipped, got %+v", out2)
	}
}

// A cycle that evaluates the container again and does not hold it clears the
// memory: its next errored scan holds nothing.
func TestU10o_CleanEvaluationClearsHold(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	// Cycle 2: app evaluated cleanly (the dry-run would apply it; a real run
	// is not needed, but dry-run does not touch the memory, so run for real).
	results2, stub2 := stackFixture(nil)
	out2 := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out2["app"].Success {
		t.Fatalf("cycle 2: app must apply, got %+v", out2)
	}
	holds, err := st.StackHoldsForContainer("app-id", "app")
	if err != nil || len(holds) != 0 {
		t.Fatalf("a clean evaluation must clear app's hold, got %v %v", holds, err)
	}
	results3, _ := stackFixture(nil)
	results3 = erroredApp(results3)
	if why := erroredScanHold(results3[0], st, scanGate(), newScanHistory(st)); why != "" {
		t.Fatalf("cleared hold must not hold: %s", why)
	}
}

// A container whose scan errors keeps its record: an errored cycle neither
// writes nor clears it, so the hold survives several errored cycles.
func TestU10o_HoldSurvivesRepeatedErroredScans(t *testing.T) {
	st := openStore(t)
	holdThenError(t, st, nil, vulnGate("app"))
	results, stub := stackFixture(nil)
	results = erroredApp(results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("third cycle: db must still be stack-skipped, got %+v", out)
	}
}

// Dry-run is side-effect free: it neither records nor clears a hold.
func TestU10o_DryRunDoesNotTouchMemory(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	upd := &updater.Updater{Docker: stub, Logger: quietLogger()}
	applyEligibleDryRun(context.Background(), results, upd, st, quietLogger(), vulnGate("app"), nil)
	if holds, err := st.StackHoldsForContainer("app-id", "app"); err != nil || len(holds) != 0 {
		t.Fatalf("dry-run must not record a hold, got %v %v", holds, err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir, "stack-holds.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write the hold memory: %v", err)
	}
	// A real hold, then a dry-run that would apply app: still held.
	applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	results2, stub2 := stackFixture(nil)
	applyEligibleDryRun(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, quietLogger(), scanGate(), nil)
	if holds, err := st.StackHoldsForContainer("app-id", "app"); err != nil || len(holds) != 1 {
		t.Fatalf("dry-run must not clear a hold, got %v %v", holds, err)
	}
}

// Unreadable hold memory holds every errored container (fail closed), and the
// next cycle does not overwrite the damaged file.
func TestU10o_UnreadableMemoryHolds(t *testing.T) {
	for name, body := range map[string]string{"corrupt": "{", "empty": "", "future version": `{"version":2,"entries":[]}`} {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			path := filepath.Join(st.DataDir, "stack-holds.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			results, stub := stackFixture(nil)
			results = erroredApp(results)
			pinResults(t, st, results)
			out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
			if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
				t.Fatalf("unknown hold state must hold the stack, got %+v", out)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != body {
				t.Fatalf("a damaged hold memory must not be overwritten, got %q %v", got, err)
			}
		})
	}
}

// A hold whose record could not be written still holds for the life of the
// process (in-memory backstop).
func TestU10o_UnwritableMemoryHoldsInProcess(t *testing.T) {
	st := openStore(t)
	// A directory where the lock file goes: every write fails, reads work.
	if err := os.Mkdir(filepath.Join(st.DataDir, "stack-holds.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, pulls := holdThenError(t, st, nil, vulnGate("app"))
	if _, err := os.Stat(filepath.Join(st.DataDir, "stack-holds.json")); !os.IsNotExist(err) {
		t.Fatalf("test setup: the write was supposed to fail: %v", err)
	}
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || len(pulls) != 0 {
		t.Fatalf("an unrecorded hold must still hold in process, got %+v pulls %v", out, pulls)
	}
}

// A recreated container (new ID, same name) keeps its hold.
func TestU10o_HoldFollowsName(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	results2, _ := stackFixture(nil)
	results2 = erroredApp(results2)
	results2[0].Container.ID = "app-id-recreated"
	why := erroredScanHold(results2[0], st, scanGate(), newScanHistory(st))
	if !strings.Contains(why, "held when last evaluated") {
		t.Fatalf("recreated app must stay held, got %q", why)
	}
}
