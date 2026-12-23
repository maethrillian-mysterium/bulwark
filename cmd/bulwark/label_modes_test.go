package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// U13: a monitor-only container produces a notification event and the apply
// pipeline (real and dry-run) never touches it, while an unlabelled neighbour
// in the same scan still applies.
func TestMonitorOnly_NotifiesNeverApplies(t *testing.T) {
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "m-id", Name: "watched", Image: ltImage, ImageID: ltImageID, Labels: map[string]string{"bulwark.monitor-only": "true"}},
			{ID: "n-id", Name: "normal", Image: ltImage, ImageID: ltImageID},
		},
		images: map[string]*docker.ImageInspect{
			ltImageID: {RepoDigests: []string{"lscr.io/linuxserver/sonarr@sha256:old"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{ltImage: "sha256:new"}}
	sc := &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig())}
	results, err := sc.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var mon, normal scanner.Result
	for _, r := range results {
		if r.Container.Name == "watched" {
			mon = r
		} else {
			normal = r
		}
	}
	if !mon.MonitorOnly || !mon.HasUpdate() {
		t.Fatalf("monitor-only result: %+v", mon)
	}
	upd := &updater.Updater{Docker: &stubUpdaterDocker{}, HealthTimeout: 50 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	sd := upd.Docker.(*stubUpdaterDocker)
	// U10e: both digests pinned and scanned, so only monitor-only keeps
	// "watched" from applying.
	st0, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pinResults(t, st0, []scanner.Result{mon, normal})
	if out := applyEligibleDryRun(context.Background(), []scanner.Result{mon}, upd, st0, slog.Default(), scanGate(), nil); len(out) != 0 {
		t.Fatalf("monitor-only SAFE update must not be eligible: %v", out)
	}
	if out := applyEligibleDryRun(context.Background(), []scanner.Result{normal}, upd, st0, slog.Default(), scanGate(), nil); !out[normal.Container.Name].Success {
		t.Fatalf("unlabelled neighbour must stay eligible: %v", out)
	}
	// Even an explicit approval cannot make a monitor-only container apply.
	mon.Assessment.Level = types.RiskReview
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDecision(store.ApprovalRecord{
		ApprovalKey: store.ApprovalKey{ContainerID: mon.Container.ID, RegistryDigest: mon.RegistryDigest},
		Decision:    store.DecisionApproved, DecidedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if got := applyEligibleDryRun(context.Background(), []scanner.Result{mon}, upd, st, slog.Default(), scanGate(), nil); len(got) != 0 {
		t.Fatalf("approval must not override monitor-only (dry-run): %v", got)
	}
	out := applyEligibleUpdates(context.Background(), []scanner.Result{mon}, upd, st, nil, slog.Default(), scanGate(), nil, nil)
	if _, ok := out["watched"]; ok || atomic.LoadInt32(&sd.pulls) != 0 {
		t.Fatalf("monitor-only must never be applied: %v pulls=%d", out, sd.pulls)
	}

	evs := notifier.EventsFromScan([]scanner.Result{mon}, time.Now())
	if len(evs) != 1 || evs[0].Container != "watched" {
		t.Fatalf("monitor-only must still notify: %+v", evs)
	}
	if evs[0].Action != types.ActionNeedsReview {
		t.Errorf("action = %v", evs[0].Action)
	}
}

func TestFilterByApproval_KeepsMonitorOnly(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDecision(store.ApprovalRecord{
		ApprovalKey: store.ApprovalKey{ContainerID: "watched", RegistryDigest: "sha256:new"},
		Decision:    store.DecisionApproved, DecidedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	evs := []notifier.Event{
		{Container: "watched", RegistryDigest: "sha256:new", MonitorOnly: true},
		{Container: "watched", RegistryDigest: "sha256:new"},
	}
	kept, decided := filterByApproval(st, evs, nil, nil, slog.Default())
	if len(kept) != 1 || !kept[0].MonitorOnly || decided != 1 {
		t.Fatalf("approval must silence only the non-monitor-only event: kept=%+v decided=%d", kept, decided)
	}
}

func TestApply_FailedDependencySkipsStandaloneDependent(t *testing.T) {
	mk := func(name string, deps ...string) scanner.Result {
		return scanner.Result{
			Container:      docker.Container{ID: name + "-id", Name: name, Image: ltImage},
			Reference:      mustRef(t, ltImage),
			LocalDigest:    "sha256:old",
			RegistryDigest: "sha256:new",
			Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
			Dependencies:   deps,
		}
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The updater has no containers to inspect, so every apply fails.
	upd := &updater.Updater{Docker: &stubUpdaterDocker{}, HealthTimeout: 50 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	results := []scanner.Result{mk("app", "db"), mk("db")}
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), nil, nil)
	if out["db"].Err == nil {
		t.Fatalf("db should have failed: %+v", out["db"])
	}
	if !out["app"].StackSkipped || out["app"].StackPeer != "db" {
		t.Fatalf("app must be skipped behind failed db: %+v", out["app"])
	}
}

func mustRef(t *testing.T, s string) registry.Reference {
	t.Helper()
	ref, err := registry.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}
