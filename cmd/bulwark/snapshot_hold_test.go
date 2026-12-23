package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func holdFixture(labels map[string]string) ([]scanner.Result, *stubUpdaterDocker) {
	results := []scanner.Result{{
		Container: docker.Container{
			ID:     "sonarr-id",
			Name:   "sonarr",
			Image:  "lscr.io/linuxserver/sonarr:4.0.10",
			Labels: labels,
		},
		LocalDigest:    "sha256:old",
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
	}}
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"sonarr-id": sampleUpdaterInspect("sonarr-id", "sonarr", "lscr.io/linuxserver/sonarr:4.0.10"),
		},
	}
	return results, stub
}

func assertSnapshotHold(t *testing.T, st *store.Store, out map[string]applyOutcome, stub *stubUpdaterDocker, wantReason string) {
	t.Helper()
	oc, ok := out["sonarr"]
	if !ok || !oc.Blocked || oc.Success {
		t.Fatalf("expected a Blocked outcome, got %+v", out)
	}
	// The notification must say why it was held, not blame the trust gate.
	if !strings.HasPrefix(oc.HoldReason, "snapshot hold: ") || !strings.Contains(oc.HoldReason, wantReason) {
		t.Fatalf("HoldReason = %q, want the snapshot hold detail containing %q", oc.HoldReason, wantReason)
	}
	if len(stub.pullOrder) != 0 {
		t.Fatalf("a held container must not be pulled, pullOrder=%v", stub.pullOrder)
	}
	events, err := st.ReadAudit(10)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	for _, e := range events {
		if e.Action == store.ActionApplyBlocked && strings.HasPrefix(e.Detail, "snapshot hold: ") && strings.Contains(e.Detail, wantReason) {
			return
		}
	}
	t.Fatalf("no apply.blocked audit starting with %q containing %q: %+v", "snapshot hold: ", wantReason, events)
}

func TestApplyEligibleUpdates_SnapshotHold(t *testing.T) {
	fr := snapshot.NewFakeRunner()
	backend := snapshot.NewZFS(fr)
	cases := []struct {
		name   string
		labels map[string]string
		snaps  snapshot.Backend
		mt     *detect.MountTable
		reason string
		advice string
	}{
		{"auto no matching bind", map[string]string{"bulwark.snapshot.auto": "true"}, backend, &detect.MountTable{}, "no writable bind mount on a snapshot-capable filesystem", "set bulwark.snapshot.dataset explicitly or bulwark.snapshot.auto=false"},
		{"auto nil mount table", map[string]string{"bulwark.snapshot.auto": "true"}, backend, nil, "mount table is unavailable", "set bulwark.snapshot.dataset explicitly or bulwark.snapshot.auto=false"},
		{"dataset but no backend", map[string]string{"bulwark.snapshot.dataset": "tank/sonarr"}, nil, nil, "no snapshot backend is active", "remove or fix the bulwark.snapshot.dataset label"},
		{"auto but no backend", map[string]string{"bulwark.snapshot.auto": "true"}, nil, &detect.MountTable{}, "no snapshot backend is active", "set bulwark.snapshot.dataset explicitly or bulwark.snapshot.auto=false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			results, stub := holdFixture(tc.labels)
			upd := &updater.Updater{Docker: stub, Snapshots: tc.snaps, MountTable: tc.mt, Logger: slog.Default()}
			pinResults(t, st, results) // U10e: pinned and scanned, so eligible
			out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
			assertSnapshotHold(t, st, out, stub, tc.reason)
			if !strings.Contains(strings.Join(auditDetails(t, st), "\n"), tc.advice) {
				t.Errorf("hold reason should carry advice %q, got %v", tc.advice, auditDetails(t, st))
			}
		})
	}
}

func auditDetails(t *testing.T, st *store.Store) []string {
	t.Helper()
	events, err := st.ReadAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	var d []string
	for _, e := range events {
		d = append(d, e.Detail)
	}
	return d
}

// autoFixture is holdFixture with sonarr bound into the ZFS dataset
// tank/apps and that dataset in the mount table.
func autoFixture(t *testing.T) ([]scanner.Result, *stubUpdaterDocker, *updater.Updater, *snapshot.FakeRunner) {
	t.Helper()
	results, stub := holdFixture(map[string]string{"bulwark.snapshot.auto": "true"})
	stub.containers["sonarr-id"].HostConfig = []byte(`{"Binds":["/mnt/tank/apps/sonarr:/config"]}`)
	stub.running = []docker.Container{{ID: "sonarr-id", Name: "sonarr"}}
	fr := snapshot.NewFakeRunner()
	upd := &updater.Updater{
		Docker:     stub,
		Snapshots:  snapshot.NewZFS(fr),
		MountTable: detect.NewMountTable([]detect.Mount{{Source: "tank/apps", MountPoint: "/mnt/tank/apps", FSType: "zfs"}}),
		Logger:     slog.Default(),
	}
	return results, stub, upd, fr
}

func TestApplyEligibleUpdates_SnapshotAutoResolvedPassesExplicitTarget(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	results, _, upd, fr := autoFixture(t)
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if oc := out["sonarr"]; !oc.Success || oc.Blocked {
		t.Fatalf("resolved auto target must apply, got %+v", oc)
	}
	found := false
	for _, c := range fr.Calls() {
		if strings.HasPrefix(c, "zfs snapshot tank/apps@bulwark-sonarr-") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a zfs snapshot of the inferred dataset, calls=%v", fr.Calls())
	}
}

// Another running container binds into the same dataset: restoring it
// would revert that container's data, so the apply pipeline holds.
func TestApplyEligibleUpdates_SnapshotAutoSharedDatasetHolds(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	results, stub, upd, fr := autoFixture(t)
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	stub.containers["radarr-id"] = sampleUpdaterInspect("radarr-id", "radarr", "example.com/radarr:1")
	stub.containers["radarr-id"].HostConfig = []byte(`{"Binds":["/mnt/tank/apps/radarr:/config"]}`)
	stub.running = append(stub.running, docker.Container{ID: "radarr-id", Name: "radarr"})
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	assertSnapshotHold(t, st, out, stub, detect.ErrSharedTarget.Error())
	if len(fr.Calls()) != 0 {
		t.Fatalf("no zfs call expected on a hold, got %v", fr.Calls())
	}
}

// A backend that cannot take an inferred target (restic) holds instead of
// being handed a ZFS dataset name.
func TestApplyEligibleUpdates_SnapshotAutoWrongBackendHolds(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	results, stub, upd, _ := autoFixture(t)
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	upd.Snapshots = namedSnapshotBackend{name: "restic"}
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	assertSnapshotHold(t, st, out, stub, "does not support auto-inferred targets")
}

// namedSnapshotBackend is a snapshot.Backend that only reports a name; the
// tests using it expect a hold before any snapshot call.
type namedSnapshotBackend struct {
	snapshot.Backend
	name string
}

func (n namedSnapshotBackend) Name() string { return n.name }

func TestApplyEligibleUpdates_NoSnapshotLabelsAppliesNormally(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	results, stub := holdFixture(map[string]string{})
	upd := &updater.Updater{Docker: stub, Logger: slog.Default()}
	pinResults(t, st, results) // U10e: pinned and scanned, so eligible
	out := applyEligibleUpdates(context.Background(), results, upd, st, nil, slog.Default(), scanGate(), api.NewMetrics(), nil)
	if oc := out["sonarr"]; !oc.Success || oc.Blocked {
		t.Fatalf("no snapshot request must apply normally, got %+v", oc)
	}
}

func TestSnapshotAdvice_FollowsPlanReason(t *testing.T) {
	cases := map[string]string{
		"label-dataset":    "remove or fix the bulwark.snapshot.dataset label",
		"label-auto":       "set bulwark.snapshot.dataset explicitly or bulwark.snapshot.auto=false",
		"override-dataset": "change the container's snapshot setting in the dashboard",
		"override-auto":    "change the container's snapshot setting in the dashboard",
	}
	for reason, want := range cases {
		if got := snapshotAdvice(reason); got != want {
			t.Errorf("snapshotAdvice(%q) = %q, want %q", reason, got, want)
		}
	}
}

func TestResolveSnapshotTarget_NoBackendHoldNotesRestart(t *testing.T) {
	_, hold := resolveSnapshotTarget(context.Background(), configstore.EffectiveSnapshotPlan{Dataset: "tank/x", Reason: "override-dataset"}, &updater.Updater{}, "id")
	if !strings.Contains(hold, "change the container's snapshot setting in the dashboard") || !strings.Contains(hold, "takes effect on restart") {
		t.Fatalf("unexpected hold: %q", hold)
	}
}

func TestResolveSnapshotTarget_InvalidInferredTargetHolds(t *testing.T) {
	results, stub, upd, _ := autoFixture(t)
	stub.containers["sonarr-id"].HostConfig = []byte(`{"Binds":["/mnt/evil/sonarr:/config"]}`)
	upd.MountTable = detect.NewMountTable([]detect.Mount{{Source: "-oevil", MountPoint: "/mnt/evil", FSType: "zfs"}})
	target, hold := resolveSnapshotTarget(context.Background(), configstore.EffectiveSnapshotPlan{Auto: true, Reason: "label-auto"}, upd, results[0].Container.ID)
	if target != "" || !strings.Contains(hold, "unusable target") {
		t.Fatalf("an invalid inferred target must hold, got target=%q hold=%q", target, hold)
	}
}
