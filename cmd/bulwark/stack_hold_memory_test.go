package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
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
	// A restart between the cycles: only the file can carry the hold.
	unrecordedHolds.reset()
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
			// The urgent-only subset outside the window and a per-image
			// trigger for db both carry app along.
			results, _ := stackFixture(tc.labels)
			results = erroredApp(results)
			if sub := withFailedHolds(results[1:], results, st, scanGate()); len(sub) != 2 {
				t.Fatalf("the urgent subset must carry the held app along, got %d", len(sub))
			}
			if sub := withPeerHolds(results[1:], results, st, scanGate()); len(sub) != 2 {
				t.Fatalf("a per-image trigger for db must carry the held app along, got %d", len(sub))
			}
			// End to end, from the file alone: the subset still skips db.
			unrecordedHolds.reset()
			sub := withFailedHolds(results[1:], results, st, scanGate())
			_, stub3 := stackFixture(tc.labels)
			out3 := applyEligibleUpdates(context.Background(), sub, &updater.Updater{Docker: stub3, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
			if oc := out3["db"]; !oc.StackSkipped || oc.StackPeer != "app" || len(stub3.pullOrder) != 0 {
				t.Fatalf("urgent subset: db must stay behind app, got %+v pulls %v", out3, stub3.pullOrder)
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
	unrecordedHolds.reset()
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
	holds, err := st.StackHoldsForContainer("app-id", "app", "media")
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
	unrecordedHolds.reset()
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
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 0 {
		t.Fatalf("dry-run must not record a hold, got %v %v", holds, err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir, "stack-holds.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write the hold memory: %v", err)
	}
	// A real hold, then a dry-run that would apply app: still held.
	applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	results2, stub2 := stackFixture(nil)
	applyEligibleDryRun(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, quietLogger(), scanGate(), nil)
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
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
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	results2, stub2 := stackFixture(nil)
	results2 = erroredApp(results2)
	out := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	pulls := stub2.pullOrder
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
	unrecordedHolds.reset() // restart: only the file can carry the hold
	results2, _ := stackFixture(nil)
	results2 = erroredApp(results2)
	results2[0].Container.ID = "app-id-recreated"
	why := erroredScanHold(results2[0], st, scanGate(), newScanHistory(st))
	if !strings.Contains(why, "held when last evaluated") {
		t.Fatalf("recreated app must stay held, got %q", why)
	}
}

// Unusable labels are a hold that carries across an errored scan too.
func TestU10o_LabelHoldCarries(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results[0].LabelProblems = []string{"bulwark.risk: unknown value"}
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	unrecordedHolds.reset()
	results2, stub2 := stackFixture(nil)
	results2 = erroredApp(results2)
	out := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("db must stay behind app's label hold, got %+v", out)
	}
}

// Review round 1, major 1: a phase-2 hold (the updater's verify-before-pull
// refused the image, nothing touched) is remembered too, not cleared. db
// applies first (dependency order); its refusal stack-skips app.
func TestU10o_VerifyBeforePullHoldCarries(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	// The fixture's digests are short, so verify-before-pull refuses them as
	// not digest-pinned: a refusal that touched nothing.
	upd := &updater.Updater{Docker: stub, Logger: quietLogger(), Verify: scanGate()}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["db"]; !oc.Blocked || !strings.HasPrefix(oc.HoldReason, "verify-before-pull") {
		t.Fatalf("cycle 1: db must be held by verify-before-pull, got %+v", out)
	}
	unrecordedHolds.reset()
	results2, stub2 := stackFixture(nil)
	results2[1].Err = errors.New("registry resolve: 503")
	results2[1].RegistryDigest, results2[1].Assessment = "", nil
	out2 := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out2["app"]; !oc.StackSkipped || oc.StackPeer != "db" || len(stub2.pullOrder) != 0 {
		t.Fatalf("app must stay behind db's verify-before-pull hold, got %+v pulls %v", out2, stub2.pullOrder)
	}
}

// A hold-only peer of a per-image trigger was not evaluated: its record is
// neither written nor cleared.
func TestU10o_HoldOnlyPeerKeepsRecord(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	results2, stub2 := stackFixture(nil)
	results2[0].HoldOnly = true
	applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
		t.Fatalf("a hold-only peer's record must be kept, got %v %v", holds, err)
	}
}

// scanRestarting scans app of stackFixture's project as a crash-looping
// container (docker.include_restarting false), with an update.
func scanRestarting(t *testing.T) scanner.Result {
	t.Helper()
	img := "example.com/app:1"
	labels := map[string]string{"com.docker.compose.project": "media", "com.docker.compose.service": "app"}
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "app-id", Name: "app", Image: img, ImageID: "sha256:lapp", State: scanner.StateRestarting, Labels: labels}},
		images:     map[string]*docker.ImageInspect{"sha256:lapp": {RepoDigests: []string{"example.com/app@sha256:old"}}},
	}
	fr := &fakeRegistry{digests: map[string]string{img: "sha256:new"}}
	sc := &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: config.Defaults()}
	res, err := sc.Scan(context.Background(), false)
	if err != nil || len(res) != 1 || !res[0].SkippedRestarting() {
		t.Fatalf("want one restarting result, got %+v %v", res, err)
	}
	return res[0]
}

// Review round 1, major 2: a crash loop is held live while it lasts and is
// not remembered, so a container whose lookup always fails is not frozen by
// one crash loop; nor does a crash-loop cycle clear an earlier hold.
func TestU10o_CrashLoopIsNotRememberedAndClearsNothing(t *testing.T) {
	t.Run("no record", func(t *testing.T) {
		st := openStore(t)
		results, stub := stackFixture(nil)
		results[0] = scanRestarting(t)
		pinResults(t, st, results)
		out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if oc := out["db"]; !oc.StackSkipped {
			t.Fatalf("a crash-looping app holds db live, got %+v", out)
		}
		unrecordedHolds.reset()
		results2, _ := stackFixture(nil)
		results2 = erroredApp(results2)
		if why := erroredScanHold(results2[0], st, scanGate(), newScanHistory(st)); why != "" {
			t.Fatalf("a past crash loop must not hold an errored scan: %s", why)
		}
	})
	t.Run("keeps an earlier hold", func(t *testing.T) {
		st := openStore(t)
		results, stub := stackFixture(nil)
		pinResults(t, st, results)
		applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
		results2, stub2 := stackFixture(nil)
		results2[0] = scanRestarting(t)
		applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
			t.Fatalf("a crash-loop cycle must keep the earlier hold, got %v %v", holds, err)
		}
	})
}

// Review round 1, minor 5: a clear computed before another process recorded
// a newer hold does not drop that hold.
func TestU10o_ClearDoesNotDropNewerHold(t *testing.T) {
	st := openStore(t)
	evalStart := time.Now().UTC()
	if err := st.UpdateStackHolds([]store.StackHoldRecord{{ContainerID: "app-id", ContainerName: "app", ComposeProject: "media", Reason: "gate", HeldAt: evalStart.Add(time.Second)}}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	rememberHolds(st, nil, []store.StackHoldRef{{ContainerID: "app-id", ContainerName: "app", ComposeProject: "media"}}, evalStart, quietLogger())
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
		t.Fatalf("a hold newer than the evaluation must survive its clear, got %v %v", holds, err)
	}
}

// Review round 2, major 1: a stack-skipped container holds its own
// depends-on dependents in its cycle, so it is remembered: a chain
// app <- db <- c must not apply c when db's scan errors next.
func TestU10o_StackSkippedChainCarries(t *testing.T) {
	st := openStore(t)
	chain := func() ([]scanner.Result, *stubUpdaterDocker) {
		results, stub := stackFixture(nil)
		for i := range results {
			delete(results[i].Container.Labels, "com.docker.compose.project")
			delete(results[i].Container.Labels, "com.docker.compose.depends_on")
		}
		results[1].Dependencies = []string{"app"} // db depends on app
		c := results[1]
		c.Container = docker.Container{ID: "c-id", Name: "c", Image: "example.com/c:1", Labels: map[string]string{}}
		c.Dependencies = []string{"db"}
		results = append(results, c)
		stub.containers["c-id"] = sampleUpdaterInspect("c-id", "c", "example.com/c:1")
		return results, stub
	}
	results, stub := chain()
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	if !out["app"].Blocked || !out["db"].StackSkipped || !out["c"].StackSkipped {
		t.Fatalf("cycle 1: app held, db and c skipped, got %+v", out)
	}
	unrecordedHolds.reset()
	results2, stub2 := chain()
	results2[1].Err = errors.New("registry resolve: 503")
	results2[1].RegistryDigest, results2[1].Assessment = "", nil
	out2 := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	if oc := out2["c"]; !oc.StackSkipped || oc.StackPeer != "db" || len(stub2.pullOrder) != 0 {
		t.Fatalf("c must stay behind db, got %+v pulls %v", out2, stub2.pullOrder)
	}
}

// Review round 2, minor 3: only a full evaluation clears. An unknown local
// digest or a skip keeps the record; monitor-only (never a hold) clears it.
func TestU10o_OnlyFullEvaluationClears(t *testing.T) {
	cases := map[string]struct {
		mutate func(*scanner.Result)
		keep   bool
	}{
		"unknown local digest": {func(r *scanner.Result) { r.LocalDigest = "" }, true},
		"skipped":              {func(r *scanner.Result) { r.Skipped, r.SkipReason = true, "excluded" }, true},
		"monitor-only":         {func(r *scanner.Result) { r.MonitorOnly = true }, false},
		"no update":            {func(r *scanner.Result) { r.RegistryDigest, r.Assessment = r.LocalDigest, nil }, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			results, stub := stackFixture(nil)
			pinResults(t, st, results)
			applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
			results2, stub2 := stackFixture(nil)
			tc.mutate(&results2[0])
			applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
			holds, err := st.StackHoldsForContainer("app-id", "app", "media")
			if err != nil || (len(holds) == 1) != tc.keep {
				t.Fatalf("keep=%v, got %v %v", tc.keep, holds, err)
			}
		})
	}
}

// peekDocker runs peek before every pull (phase 2).
type peekDocker struct {
	*stubUpdaterDocker
	peek func()
}

func (p peekDocker) PullImage(ctx context.Context, ref string) error {
	p.peek()
	return p.stubUpdaterDocker.PullImage(ctx, ref)
}

// Review round 2, minor 4: phase 1's holds are on disk before phase 2
// touches any container (a crash mid-apply cannot lose them), and the phase
// clears only records older than its own start.
func TestU10o_PhaseOneWriteAndEvalStart(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(map[string]string{"bulwark.snapshot.dataset": "tank/app"})
	results = append(results, scanner.Result{
		Container:      docker.Container{ID: "solo-id", Name: "solo", Image: "example.com/solo:1", Labels: map[string]string{}},
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     results[0].Assessment,
	})
	stub.containers["solo-id"] = sampleUpdaterInspect("solo-id", "solo", "example.com/solo:1")
	pinResults(t, st, results)
	sawHold := false
	peek := func() {
		holds, err := st.StackHoldsForContainer("app-id", "app", "media")
		sawHold = err == nil && len(holds) == 1
		// Another process holds solo while this phase runs.
		if err := st.UpdateStackHolds([]store.StackHoldRecord{{ContainerID: "solo-id", ContainerName: "solo", Reason: "other process"}}, nil, time.Time{}); err != nil {
			t.Error(err)
		}
	}
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: peekDocker{stub, peek}, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["solo"].Success {
		t.Fatalf("solo must apply, got %+v", out)
	}
	if !sawHold {
		t.Fatal("app's phase-1 hold must be on disk before phase 2 pulls anything")
	}
	if holds, err := st.StackHoldsForContainer("solo-id", "solo", ""); err != nil || len(holds) != 1 {
		t.Fatalf("a hold recorded after this phase started must survive its clear, got %v %v", holds, err)
	}
}

// holdApp runs a real cycle in which the trust gate holds app.
func holdApp(t *testing.T, st *store.Store) {
	t.Helper()
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)
	if !out["app"].Blocked {
		t.Fatalf("app must be held, got %+v", out)
	}
}

// Review round 3, major 1: a cycle whose eligibility checks could not run
// (unreadable failure memory, no vulnerability scanner) clears nothing.
func TestU10o_UnknownEligibilityClearsNothing(t *testing.T) {
	cases := map[string]func(*testing.T, *store.Store) *verify.Gate{
		"unreadable failure memory": func(t *testing.T, st *store.Store) *verify.Gate {
			if err := os.WriteFile(filepath.Join(st.DataDir, "failed-applies.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			return scanGate()
		},
		"no vulnerability scanner": func(*testing.T, *store.Store) *verify.Gate { return nil },
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			holdApp(t, st)
			gate := arrange(t, st)
			results, stub := stackFixture(nil)
			applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), gate, api.NewMetrics(), nil)
			if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
				t.Fatalf("a cycle that could not judge app must keep its hold, got %v %v", holds, err)
			}
		})
	}
}

// Review round 3, major 2: a scan that succeeded without learning app's
// running digest is judged from memory, so db stays held in that cycle.
func TestU10o_UnknownDigestHoldsFromMemory(t *testing.T) {
	st := openStore(t)
	holdApp(t, st)
	unrecordedHolds.reset()
	results, stub := stackFixture(nil)
	results[0].LocalDigest = ""
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || len(stub.pullOrder) != 0 {
		t.Fatalf("db must stay behind app, whose digest is unknown, got %+v pulls %v", out, stub.pullOrder)
	}
	if sub := withFailedHolds(results[1:], results, st, scanGate()); len(sub) != 2 {
		t.Fatalf("the urgent subset must carry app along, got %d", len(sub))
	}
}

// cancelDocker fails every inspect as if the cycle was cancelled.
type cancelDocker struct{ *stubUpdaterDocker }

func (c cancelDocker) InspectContainer(context.Context, string) (*docker.ContainerInspect, error) {
	return nil, context.Canceled
}

// Review round 3, major 3: an apply that did not run (cancelled) is no
// verdict: a phase-2 hold recorded earlier is kept.
func TestU10o_CancelledApplyKeepsHold(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	// Short fixture digests: verify-before-pull refuses db, touching nothing.
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger(), Verify: scanGate()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if holds, _ := st.StackHoldsForContainer("db-id", "db", "media"); len(holds) != 1 {
		t.Fatalf("cycle 1: db's refusal must be recorded, got %v", holds)
	}
	results2, stub2 := stackFixture(nil)
	out := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: cancelDocker{stub2}, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if out["db"].Success {
		t.Fatalf("cycle 2: db must not apply, got %+v", out)
	}
	if holds, err := st.StackHoldsForContainer("db-id", "db", "media"); err != nil || len(holds) != 1 {
		t.Fatalf("a cancelled apply must keep db's hold, got %v %v", holds, err)
	}
}

// Review round 3, minor 4: a skip behind a crash loop is not recorded, so
// one crash loop does not freeze a peer whose lookup always fails.
func TestU10o_SkipBehindCrashLoopNotRecorded(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	results[0] = scanRestarting(t)
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["db"].StackSkipped {
		t.Fatalf("db must be skipped behind the crash loop, got %+v", out)
	}
	if holds, err := st.StackHoldsForContainer("db-id", "db", "media"); err != nil || len(holds) != 0 {
		t.Fatalf("a skip behind a crash loop must not be recorded, got %v %v", holds, err)
	}
}

// Review round 3, minor 5: once writes work again, a clean evaluation
// releases a hold the backstop kept (no wedge for the life of the process).
func TestU10o_BackstopReleasesAfterCleanWrite(t *testing.T) {
	st := openStore(t)
	lock := filepath.Join(st.DataDir, "stack-holds.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	holdApp(t, st)
	if len(unrecordedHolds.forContainer(st, "app-id", "app", "media")) != 1 {
		t.Fatal("test setup: the failed write must be in the backstop")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	results, stub := stackFixture(nil)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["app"].Success {
		t.Fatalf("app must apply cleanly, got %+v", out)
	}
	results2, stub2 := stackFixture(nil)
	results2 = erroredApp(results2)
	out2 := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out2["db"].Success {
		t.Fatalf("a released hold must not keep db skipped, got %+v", out2)
	}
}

// chainFixture: compose project media = {app, db}; c outside it depends on db.
func chainFixture() ([]scanner.Result, *stubUpdaterDocker) {
	results, stub := stackFixture(nil)
	c := results[1]
	c.Container = docker.Container{ID: "c-id", Name: "c", Image: "example.com/c:1", Labels: map[string]string{}}
	c.Dependencies = []string{"db"}
	stub.containers["c-id"] = sampleUpdaterInspect("c-id", "c", "example.com/c:1")
	return append(results, c), stub
}

func erroredAt(r *scanner.Result) {
	r.Err = errors.New("registry resolve: 503")
	r.RegistryDigest, r.Assessment = "", nil
}

// Review round 4, major 1: an incomplete scan behind a crash loop (held
// live) or behind a failure this cycle holds its own depends-on dependents,
// as the stack-skip it would have had on a good scan would; in a full cycle
// and in the urgent subset.
func TestU10o_ChainThroughIncompleteScan(t *testing.T) {
	t.Run("crash loop", func(t *testing.T) {
		st := openStore(t)
		results, stub := chainFixture()
		results[0] = scanRestarting(t)
		erroredAt(&results[1])
		pinResults(t, st, results)
		upd := &updater.Updater{Docker: stub, Logger: quietLogger()}
		out := applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if oc := out["c"]; !oc.StackSkipped || oc.StackPeer != "db" || len(stub.pullOrder) != 0 {
			t.Fatalf("c must stay behind db, got %+v pulls %v", out, stub.pullOrder)
		}
		sub := withFailedHolds(results[2:], results, st, scanGate())
		out = applyEligibleUpdates(context.Background(), sub, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if oc := out["c"]; !oc.StackSkipped || len(stub.pullOrder) != 0 {
			t.Fatalf("urgent subset: c must stay behind db, got %+v pulls %v", out, stub.pullOrder)
		}
	})
	t.Run("failure this cycle", func(t *testing.T) {
		st := openStore(t)
		results, stub := chainFixture()
		erroredAt(&results[1])
		pinResults(t, st, results)
		stub.failPull = true // app's apply fails
		out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if out["app"].Success || out["app"].StackSkipped {
			t.Fatalf("test setup: app must fail, got %+v", out)
		}
		if oc := out["c"]; !oc.StackSkipped || oc.StackPeer != "db" {
			t.Fatalf("c must stay behind db, whose project failed, got %+v", out)
		}
	})
}

func seedHold(t *testing.T, st *store.Store, id, name, project string) {
	t.Helper()
	if err := st.UpdateStackHolds([]store.StackHoldRecord{{ContainerID: id, ContainerName: name, ComposeProject: project, Reason: "earlier hold", HeldAt: time.Now().UTC().Add(-time.Hour)}}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

// errSigVerifier cannot complete any signature check.
type errSigVerifier struct{}

func (errSigVerifier) Verify(context.Context, string, verify.SignaturePolicy) verify.SignatureResult {
	return verify.SignatureResult{Evaluated: true, Err: errors.New("rekor unreachable")}
}

// Review round 4, major 2 and minor 3: which verdicts clear a remembered
// hold (definite, not a hold) and which keep it (a check that did not run).
func TestU10o_VerdictsThatClear(t *testing.T) {
	sig := func(v verify.SignatureVerifier) *verify.Gate {
		g := sigGate(verify.ModeBlock, "")
		g.Signature = v
		return g
	}
	cases := map[string]struct {
		arrange func(*testing.T, *store.Store, *scanner.Result) *verify.Gate
		keep    bool
	}{
		// Unpinned and signed: a pin would bypass the cooldown.
		"cooldown measured": {func(_ *testing.T, _ *store.Store, r *scanner.Result) *verify.Gate {
			r.CooldownReason, r.CooldownUntil = "image first seen recently", time.Now().Add(time.Hour)
			return sigGate(verify.ModeBlock, "")
		}, false},
		"cooldown unchecked": {func(_ *testing.T, _ *store.Store, r *scanner.Result) *verify.Gate {
			r.CooldownReason = "first-seen memory unreadable or unwritable: boom"
			return sigGate(verify.ModeBlock, "")
		}, true},
		"definitely unsigned": {func(*testing.T, *store.Store, *scanner.Result) *verify.Gate {
			return sig(refSigVerifier{bad: "app"})
		}, false},
		"signature check errored": {func(*testing.T, *store.Store, *scanner.Result) *verify.Gate {
			return sig(errSigVerifier{})
		}, true},
		"approval state unreadable": {func(t *testing.T, st *store.Store, _ *scanner.Result) *verify.Gate {
			if err := os.WriteFile(filepath.Join(st.DataDir, "approvals.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			return scanGate()
		}, true},
		"breaking": {func(_ *testing.T, _ *store.Store, r *scanner.Result) *verify.Gate {
			r.Assessment.Level = types.RiskBreaking
			return scanGate()
		}, false},
		"review awaiting approval": {func(_ *testing.T, _ *store.Store, r *scanner.Result) *verify.Gate {
			r.Assessment.Level = types.RiskReview
			return scanGate()
		}, false},
		"rejected": {func(t *testing.T, st *store.Store, r *scanner.Result) *verify.Gate {
			if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "app", RegistryDigest: r.RegistryDigest}, Decision: store.DecisionRejected, DecidedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			return scanGate()
		}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			seedHold(t, st, "app-id", "app", "media")
			results, stub := stackFixture(nil)
			results[0].Assessment = &types.RiskAssessment{Level: types.RiskSafe}
			gate := tc.arrange(t, st, &results[0])
			applyEligibleUpdates(context.Background(), results[:1], &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), gate, api.NewMetrics(), nil)
			holds, err := st.StackHoldsForContainer("app-id", "app", "media")
			if err != nil || (len(holds) == 1) != tc.keep {
				t.Fatalf("keep=%v, got %v %v", tc.keep, holds, err)
			}
		})
	}
}

// Review round 4, minor 3c: a stack-skip behind a container held only from
// memory (its scan errored) is recorded, so a chain survives the next cycle.
func TestU10o_SkipBehindMemoryHoldIsRecorded(t *testing.T) {
	st := openStore(t)
	seedHold(t, st, "app-id", "app", "media")
	results, stub := stackFixture(nil)
	results = erroredApp(results)
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["db"].StackSkipped {
		t.Fatalf("db must be skipped behind app, got %+v", out)
	}
	if holds, err := st.StackHoldsForContainer("db-id", "db", "media"); err != nil || len(holds) != 1 {
		t.Fatalf("db's skip behind a memory hold must be recorded, got %v %v", holds, err)
	}
}

// Review round 5, major 1: a hold kept only in memory (its write failed) is
// written once writes work again, so a restart after that keeps it.
func TestU10o_BackstopHoldPersistedWhenWritesRecover(t *testing.T) {
	st := openStore(t)
	lock := filepath.Join(st.DataDir, "stack-holds.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	holdApp(t, st)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	for cycle := 2; cycle <= 3; cycle++ {
		if cycle == 3 {
			unrecordedHolds.reset() // restart
		}
		results, stub := stackFixture(nil)
		results = erroredApp(results)
		out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || len(stub.pullOrder) != 0 {
			t.Fatalf("cycle %d: db must stay behind app, got %+v pulls %v", cycle, out, stub.pullOrder)
		}
	}
}

// Review round 5, minor 1: the phase clears nothing recorded after the scan
// it judges started, even if that was before the phase itself.
func TestU10o_ClearBoundIsScanStart(t *testing.T) {
	st := openStore(t)
	scanStart := time.Now().UTC().Add(-10 * time.Second)
	if err := st.UpdateStackHolds([]store.StackHoldRecord{{ContainerID: "app-id", ContainerName: "app", ComposeProject: "media", Reason: "other process", HeldAt: scanStart.Add(time.Second)}}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	out := applyEligibleUpdates(withScanStart(context.Background(), scanStart), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["app"].Success {
		t.Fatalf("app must apply, got %+v", out)
	}
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
		t.Fatalf("a hold recorded after the scan started must survive, got %v %v", holds, err)
	}
}

// standalone returns a pinned-able standalone result with an update.
func standalone(stub *stubUpdaterDocker, name string, deps ...string) scanner.Result {
	stub.containers[name+"-id"] = sampleUpdaterInspect(name+"-id", name, "example.com/"+name+":1")
	r := scanner.Result{
		Container:      docker.Container{ID: name + "-id", Name: name, Image: "example.com/" + name + ":1", Labels: map[string]string{}},
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
		Dependencies:   deps,
	}
	r.Reference, _ = registry.Parse(r.Container.Image)
	return r
}

// Review round 5, minor 2 and t1/t2: chains through incomplete scans of any
// depth and order: behind a held container (no project), and behind a
// failure earlier in the cycle.
func TestU10o_DeepChainsThroughIncompleteScans(t *testing.T) {
	t.Run("behind a held container, out of order", func(t *testing.T) {
		st := openStore(t)
		_, stub := stackFixture(nil)
		x1, x2 := standalone(stub, "x1", "h"), standalone(stub, "x2", "x1")
		erroredAt(&x1)
		erroredAt(&x2)
		// Scan order puts every dependent first.
		results := []scanner.Result{standalone(stub, "d", "x2"), x2, x1, standalone(stub, "h")}
		pinResults(t, st, results)
		out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("/h:"), api.NewMetrics(), nil)
		if !out["h"].Blocked {
			t.Fatalf("test setup: h must be held, got %+v", out)
		}
		if oc := out["d"]; !oc.StackSkipped || oc.StackPeer != "x2" || len(stub.pullOrder) != 0 {
			t.Fatalf("d must stay behind x2 -> x1 -> h, got %+v pulls %v", out, stub.pullOrder)
		}
	})
	t.Run("behind a memory hold with no outcome", func(t *testing.T) {
		st := openStore(t)
		_, stub := stackFixture(nil)
		h, x1 := standalone(stub, "h"), standalone(stub, "x1", "h")
		erroredAt(&h)
		erroredAt(&x1)
		seedHold(t, st, "h-id", "h", "")
		results := []scanner.Result{standalone(stub, "d", "x1"), x1, h}
		pinResults(t, st, results)
		out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if oc := out["d"]; !oc.StackSkipped || oc.StackPeer != "x1" || len(stub.pullOrder) != 0 {
			t.Fatalf("d must stay behind x1 -> memory-held h, got %+v pulls %v", out, stub.pullOrder)
		}
	})
	t.Run("behind a failure", func(t *testing.T) {
		st := openStore(t)
		results, stub := stackFixture(nil)
		erroredAt(&results[1]) // db in media; app's apply fails
		y := standalone(stub, "y", "db")
		erroredAt(&y)
		results = append(results, y, standalone(stub, "d", "y"))
		pinResults(t, st, results)
		stub.failPull = true
		out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if out["app"].Success || out["app"].StackSkipped {
			t.Fatalf("test setup: app must fail, got %+v", out)
		}
		if oc := out["d"]; !oc.StackSkipped || oc.StackPeer != "y" {
			t.Fatalf("d must stay behind y -> db -> failed media, got %+v", out)
		}
	})
}

// Merge with U10i: bulwark's own container is held without holding its
// project, so it is never recorded either (its errored scan must not start
// holding its peers).
func TestU10o_SelfHoldIsNotRecorded(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	upd := &updater.Updater{Docker: stub, Logger: quietLogger(), SelfID: "app-id"}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["app"].Blocked || !out["db"].Success {
		t.Fatalf("app (self) held, db applied, got %+v", out)
	}
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 0 {
		t.Fatalf("the self hold must not be recorded, got %v %v", holds, err)
	}
}

// Review round 6, major 1: an incomplete scan recorded in history is not a
// "last good scan": it must not hide a failure recorded before it.
func TestU10o_IncompleteHistoryRowDoesNotHideFailure(t *testing.T) {
	st := openStore(t)
	d := "sha256:" + strings.Repeat("1", 64)
	running := "sha256:" + strings.Repeat("9", 64)
	at := time.Now().UTC()
	rows := []struct {
		row store.ScanResultRecord
		at  time.Time
	}{
		{store.ScanResultRecord{ContainerID: "db-id", ContainerName: "db", UpdateAvailable: true, LocalDigest: running, RegistryDigest: d, Level: types.RiskSafe}, at.Add(-3 * time.Hour)},
		// Image inspect failed: no running digest, no error.
		{store.ScanResultRecord{ContainerID: "db-id", ContainerName: "db", RegistryDigest: d, Level: types.RiskSafe}, at.Add(-time.Hour)},
	}
	for _, r := range rows {
		if _, err := st.RecordScan(store.ScanRecord{StartedAt: r.at, Results: []store.ScanResultRecord{r.row}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerID: "db-id", ContainerName: "db", RegistryDigest: d, RolledBack: true, FailedAt: at.Add(-2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	results, _ := stackFixture(nil)
	db := results[1]
	erroredAt(&db)
	db.LocalDigest = running
	if why := erroredScanHold(db, st, scanGate(), newScanHistory(st)); why == "" {
		t.Fatal("the failure before an incomplete history row must still hold")
	}
}

// listHookDocker runs onList while the scanner lists containers.
type listHookDocker struct {
	*fakeDocker
	onList func()
}

func (l listHookDocker) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	l.onList()
	return l.fakeDocker.ListContainers(ctx, all)
}

// Review round 6, minor 1: runScanCycle bounds the clears by the scan's
// start: a hold another process records during the scan survives.
func TestU10o_ScanCycleClearBoundWiring(t *testing.T) {
	st := openStore(t)
	img := "registry.example.com/acme/app:1"
	old := "sha256:oldapp"
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "id-app", Name: "app", Image: img, ImageID: "sha256:lapp", Labels: map[string]string{}}},
		images:     map[string]*docker.ImageInspect{"sha256:lapp": {RepoDigests: []string{"registry.example.com/acme/app@" + old}}},
	}
	fr := &fakeRegistry{digests: map[string]string{img: old}} // no update: a clean verdict
	hook := listHookDocker{fd, func() {
		if err := st.UpdateStackHolds([]store.StackHoldRecord{{ContainerID: "id-app", ContainerName: "app", Reason: "other process"}}, nil, time.Time{}); err != nil {
			t.Error(err)
		}
		time.Sleep(5 * time.Millisecond)
	}}
	cfg := config.Defaults()
	stub := &stubUpdaterDocker{startupHealth: docker.HealthHealthy, containers: map[string]*docker.ContainerInspect{}}
	_, err := runScanCycle(context.Background(), scanCycleConfig{
		Scanner: &scanner.Scanner{Docker: hook, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg},
		Store:   st,
		Updater: &updater.Updater{Docker: stub},
		Apply:   true,
		Gate:    scanGate(),
		Now:     time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if holds, err := st.StackHoldsForContainer("id-app", "app", ""); err != nil || len(holds) != 1 {
		t.Fatalf("a hold recorded during the scan must survive its verdict, got %v %v", holds, err)
	}
}

// Review round 6, minor 3 and nits: a monitor-only container whose scan is
// incomplete keeps its record; bulwark's own container with an incomplete
// scan holds no peers.
func TestU10o_MonitorOnlyIncompleteAndSelfIncomplete(t *testing.T) {
	t.Run("monitor-only incomplete keeps", func(t *testing.T) {
		st := openStore(t)
		seedHold(t, st, "app-id", "app", "media")
		results, stub := stackFixture(nil)
		results[0].MonitorOnly = true
		results[0].LocalDigest = ""
		applyEligibleUpdates(context.Background(), results[:1], &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
			t.Fatalf("an incomplete monitor-only scan must keep the record, got %v %v", holds, err)
		}
	})
	t.Run("self incomplete holds no peers", func(t *testing.T) {
		st := openStore(t)
		results, stub := stackFixture(nil)
		erroredAt(&results[0])
		pinResults(t, st, results)
		// Unreadable hold memory: any other errored container would hold.
		if err := os.WriteFile(filepath.Join(st.DataDir, "stack-holds.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		upd := &updater.Updater{Docker: stub, Logger: quietLogger(), SelfID: "app-id"}
		out := applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
		if !out["db"].Success {
			t.Fatalf("bulwark's own errored scan must not hold db, got %+v", out)
		}
	})
}

// Review round 6, nit 1: a clean evaluation also clears an unwritten hold
// from the backstop while writes still fail.
func TestU10o_BackstopClearWhileWritesFail(t *testing.T) {
	st := openStore(t)
	if err := os.Mkdir(filepath.Join(st.DataDir, "stack-holds.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	holdApp(t, st)
	results, stub := stackFixture(nil)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if got := unrecordedHolds.forContainer(st, "app-id", "app", "media"); len(got) != 0 {
		t.Fatalf("a clean evaluation must clear the unwritten hold, got %v", got)
	}
}

// Review round 6, minor 2: a phase-2 refusal is on disk before the next
// apply in the same phase runs.
func TestU10o_PhaseTwoRefusalWrittenAtOnce(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	for i := range results {
		results[i].RegistryDigest = "sha256:" + strings.Repeat(string(rune('a'+i)), 64)
	}
	solo := standalone(stub, "solo")
	solo.RegistryDigest = "sha256:" + strings.Repeat("e", 64)
	results = append(results, solo)
	pinResults(t, st, results)
	saw := false
	peek := func() {
		holds, err := st.StackHoldsForContainer("db-id", "db", "media")
		saw = saw || (err == nil && len(holds) == 1)
	}
	upd := &updater.Updater{Docker: peekDocker{stub, peek}, Logger: quietLogger(), Verify: vulnGate("/db:")}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if !out["db"].Blocked || !out["solo"].Success {
		t.Fatalf("db refused, solo applied, got %+v", out)
	}
	if !saw {
		t.Fatal("db's refusal must be on disk before solo's pull")
	}
}

// Review round 7, major 1: a check that cannot run on a good scan (the
// signature check errored, the cooldown could not be measured) is no
// verdict, and the remembered hold keeps holding: a pinned db stays behind.
func TestU10o_CheckThatCannotRunKeepsHolding(t *testing.T) {
	cases := map[string]func(*scanner.Result) *verify.Gate{
		"signature check errored": func(*scanner.Result) *verify.Gate {
			g := sigGate(verify.ModeBlock, "")
			g.Signature = errSigVerifier{}
			return g
		},
		"cooldown unmeasured": func(r *scanner.Result) *verify.Gate {
			r.CooldownReason = "first-seen memory unreadable or unwritable: boom"
			return sigGate(verify.ModeBlock, "")
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			seedHold(t, st, "app-id", "app", "media")
			results, stub := stackFixture(nil)
			pinResults(t, st, results[1:]) // db pinned; app unpinned SAFE
			gate := arrange(&results[0])
			out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), gate, api.NewMetrics(), nil)
			if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || len(stub.pullOrder) != 0 {
				t.Fatalf("db must stay behind app, got %+v pulls %v", out, stub.pullOrder)
			}
		})
	}
}

// Review round 7, major 1 (subsets): a peer outside the subset that was
// held when last evaluated rides along as a hold, even with a good scan.
func TestU10o_SubsetCarriesRememberedPeer(t *testing.T) {
	st := openStore(t)
	seedHold(t, st, "app-id", "app", "media")
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	sub := withFailedHolds(results[1:], results, st, scanGate())
	out := applyEligibleUpdates(context.Background(), sub, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["db"]; !oc.StackSkipped || oc.StackPeer != "app" || len(stub.pullOrder) != 0 {
		t.Fatalf("urgent subset: db must stay behind remembered app, got %+v pulls %v", out, stub.pullOrder)
	}
	if holds, _ := st.StackHoldsForContainer("app-id", "app", "media"); len(holds) != 1 {
		t.Fatalf("a carried hold-only peer keeps its record, got %v", holds)
	}
	// A monitor-only peer is never carried.
	results[0].MonitorOnly = true
	if sub := withFailedHolds(results[1:], results, st, scanGate()); len(sub) != 1 {
		t.Fatalf("a monitor-only peer must not be carried, got %d", len(sub))
	}
	erroredAt(&results[0])
	if sub := withFailedHolds(results[1:], results, st, scanGate()); len(sub) != 1 {
		t.Fatalf("an errored monitor-only peer must not be carried, got %d", len(sub))
	}
}

// Review round 7, minor 2: a depends-on chain outside any compose project
// through an incomplete scan behind a dependency that failed this cycle.
func TestU10o_ChainBehindFailedDependency(t *testing.T) {
	st := openStore(t)
	_, stub := stackFixture(nil)
	f, i := standalone(stub, "f"), standalone(stub, "i", "f")
	erroredAt(&i)
	results := []scanner.Result{f, i, standalone(stub, "d", "i")}
	pinResults(t, st, results)
	stub.failPull = true
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if out["f"].Success || out["f"].StackSkipped {
		t.Fatalf("test setup: f must fail, got %+v", out)
	}
	if oc := out["d"]; !oc.StackSkipped || oc.StackPeer != "i" {
		t.Fatalf("d must stay behind i -> failed f, got %+v", out)
	}
}

// Review round 8, minor 1: a failed hold is remembered too. Its digest
// failed on another container and no scan history is left, so only the
// record keeps app held when its scan errors; a re-approval waits for the
// next good scan.
func TestU10o_FailedHoldIsRemembered(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerID: "other-id", ContainerName: "other", RegistryDigest: results[0].RegistryDigest, RolledBack: true, FailedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if out["app"].Success || out["db"].Success {
		t.Fatalf("cycle 1: the failed digest must hold, got %+v", out)
	}
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 || holds[0].Kind != "failed" {
		t.Fatalf("cycle 1: app's failed hold must be recorded, got %v %v", holds, err)
	}
	unrecordedHolds.reset()
	approveAt(t, st, "app", results[0].RegistryDigest, time.Now().UTC().Add(time.Second))
	results2, _ := stackFixture(nil)
	results2 = erroredApp(results2)
	if why := erroredScanHold(results2[0], st, scanGate(), nil); why == "" {
		t.Fatal("a remembered failed hold must hold an errored scan")
	}
}

// Review round 8, minor 3: an incomplete scan without an error (a digest
// unknown) behind a held peer holds its depends-on dependents; a missing
// registry digest is incomplete too.
func TestU10o_DigestUnknownChainAndRegistryDigest(t *testing.T) {
	st := openStore(t)
	results, stub := chainFixture()
	results[0] = scanRestarting(t)
	results[1].LocalDigest = "" // db: inspect failed, no error
	pinResults(t, st, results)
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["c"]; !oc.StackSkipped || oc.StackPeer != "db" || len(stub.pullOrder) != 0 {
		t.Fatalf("c must stay behind db, got %+v pulls %v", out, stub.pullOrder)
	}

	st2 := openStore(t)
	holdApp(t, st2)
	unrecordedHolds.reset()
	results2, stub2 := stackFixture(nil)
	results2[0].RegistryDigest = ""
	out2 := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st2, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out2["db"]; !oc.StackSkipped || oc.StackPeer != "app" {
		t.Fatalf("db must stay behind app, whose registry digest is unknown, got %+v", out2)
	}
}

// Review round 8, minor 2: a skipped monitor-only container keeps its record.
func TestU10o_SkippedMonitorOnlyKeeps(t *testing.T) {
	st := openStore(t)
	seedHold(t, st, "app-id", "app", "media")
	results, stub := stackFixture(nil)
	results[0].MonitorOnly = true
	results[0].Skipped, results[0].SkipReason = true, "excluded"
	applyEligibleUpdates(context.Background(), results[:1], &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if holds, err := st.StackHoldsForContainer("app-id", "app", "media"); err != nil || len(holds) != 1 {
		t.Fatalf("a skipped monitor-only container must keep its record, got %v %v", holds, err)
	}
}
