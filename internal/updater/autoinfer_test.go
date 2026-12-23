package updater

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
)

// listingDocker adds the ListContainers capability auto-inference needs.
type listingDocker struct {
	*fakeDocker
	running []docker.Container
	listErr error
}

func (l *listingDocker) ListContainers(_ context.Context, _ bool) ([]docker.Container, error) {
	return l.running, l.listErr
}

func bindInspect(id, name, bind string) *docker.ContainerInspect {
	ci := sampleInspect(id, name, "example.com/"+name+":1.0")
	ci.HostConfig = json.RawMessage(`{"Mounts":[{"Type":"bind","Source":"` + bind + `","Target":"/config"}]}`)
	return ci
}

// namedBackend reports a real backend name so auto-infer accepts it.
type namedBackend struct {
	*fakeSnapshotBackend
	name string
}

func (n namedBackend) Name() string { return n.name }

func autoInferUpdater(d DockerClient, snap *fakeSnapshotBackend) *Updater {
	return &Updater{
		Docker:    d,
		Snapshots: namedBackend{snap, "zfs"},
		MountTable: detect.NewMountTable([]detect.Mount{
			{Source: "tank/apps", MountPoint: "/mnt/tank/apps", FSType: "zfs"},
			{Source: "tank/apps/db", MountPoint: "/mnt/tank/apps/db", FSType: "zfs"},
		}),
		StartupGrace:    time.Millisecond,
		StabilityWindow: time.Millisecond,
		HealthInterval:  time.Millisecond,
		HealthTimeout:   100 * time.Millisecond,
	}
}

func assertNoMutation(t *testing.T, fd *fakeDocker, snap *fakeSnapshotBackend) {
	t.Helper()
	for _, op := range fd.ops {
		if strings.HasPrefix(op, "pull") || strings.HasPrefix(op, "stop") || strings.HasPrefix(op, "rename") || strings.HasPrefix(op, "create") {
			t.Fatalf("container mutated after refusal: %v", fd.ops)
		}
	}
	if len(snap.snapshots) != 0 {
		t.Fatalf("snapshot taken after refusal: %v", snap.snapshots)
	}
}

// Two running containers bind into tank/apps: auto-infer refuses and the
// update aborts before any container change.
func TestAutoInfer_SharedDatasetRefuses(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr"),
		"r-id": bindInspect("r-id", "radarr", "/mnt/tank/apps/radarr"),
	}}
	ld := &listingDocker{fakeDocker: fd, running: []docker.Container{
		{ID: "s-id", Name: "sonarr"}, {ID: "r-id", Name: "radarr"},
	}}
	snap := &fakeSnapshotBackend{}
	_, err := autoInferUpdater(ld, snap).InferSnapshotTarget(context.Background(), "s-id")
	if !errors.Is(err, detect.ErrSharedTarget) || !strings.Contains(err.Error(), "radarr") {
		t.Fatalf("err = %v, want ErrSharedTarget naming radarr", err)
	}
	assertNoMutation(t, fd, snap)
}

// applyInferred mirrors the apply pipeline: infer, then apply with the
// inferred target marked as such.
func applyInferred(t *testing.T, u *Updater, id, image, label string) Result {
	t.Helper()
	target, err := u.InferSnapshotTarget(context.Background(), id)
	if err != nil {
		t.Fatalf("InferSnapshotTarget: %v", err)
	}
	return u.ApplyWithOptions(context.Background(), id, image,
		ApplyOptions{SnapshotTarget: target, SnapshotInferred: true, SnapshotLabel: label})
}

// An inferred apply without a target is refused before any side effect.
func TestAutoInfer_InferredWithoutTargetRefuses(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")}}
	snap := &fakeSnapshotBackend{}
	res := autoInferUpdater(&listingDocker{fakeDocker: fd}, snap).ApplyWithOptions(context.Background(), "s-id", "example.com/sonarr:1.1",
		ApplyOptions{SnapshotInferred: true})
	if res.Err == nil || !strings.Contains(res.Err.Error(), "snapshot auto-infer") {
		t.Fatalf("err = %v, want a refusal", res.Err)
	}
	assertNoMutation(t, fd, snap)
}

func TestAutoInfer_ExclusiveDatasetSnapshots(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"d-id": bindInspect("d-id", "db", "/mnt/tank/apps/db/data"),
		"r-id": bindInspect("r-id", "radarr", "/mnt/tank/apps/radarr"),
	}}
	fd.healthTimeline = func(int) docker.HealthStatus { return docker.HealthNone }
	ld := &listingDocker{fakeDocker: fd, running: []docker.Container{
		{ID: "d-id", Name: "db"}, {ID: "r-id", Name: "radarr"},
	}}
	snap := &fakeSnapshotBackend{}
	res := applyInferred(t, autoInferUpdater(ld, snap), "d-id", "example.com/db:1.1", "db")
	if res.Err != nil {
		t.Fatalf("Apply: %v\nops: %v", res.Err, fd.ops)
	}
	if len(snap.snapshots) != 1 || !strings.Contains(snap.snapshots[0], "tank/apps/db") {
		t.Fatalf("snapshots = %v, want one of tank/apps/db", snap.snapshots)
	}
}

func TestAutoInfer_FailsClosed(t *testing.T) {
	cases := map[string]func() (*Updater, *fakeDocker, *fakeSnapshotBackend){
		"no bind on snapshot fs": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/srv/sonarr")}}
			snap := &fakeSnapshotBackend{}
			return autoInferUpdater(&listingDocker{fakeDocker: fd}, snap), fd, snap
		},
		"no mount table": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")}}
			snap := &fakeSnapshotBackend{}
			u := autoInferUpdater(&listingDocker{fakeDocker: fd}, snap)
			u.MountTable = nil
			return u, fd, snap
		},
		"client cannot list": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")},
				failurePoints: map[string]error{"list": errors.New("no listing")}}
			snap := &fakeSnapshotBackend{}
			return autoInferUpdater(fd, snap), fd, snap
		},
		"backend without auto-infer": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")}}
			snap := &fakeSnapshotBackend{}
			u := autoInferUpdater(&listingDocker{fakeDocker: fd}, snap)
			u.Snapshots = namedBackend{snap, "restic"}
			return u, fd, snap
		},
		"no snapshot backend": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")}}
			snap := &fakeSnapshotBackend{}
			u := autoInferUpdater(&listingDocker{fakeDocker: fd}, snap)
			u.Snapshots = nil
			return u, fd, snap
		},
		"unusable inferred target": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/evil/sonarr")}}
			snap := &fakeSnapshotBackend{}
			u := autoInferUpdater(&listingDocker{fakeDocker: fd}, snap)
			u.MountTable = detect.NewMountTable([]detect.Mount{{Source: "-oevil", MountPoint: "/mnt/evil", FSType: "zfs"}})
			return u, fd, snap
		},
		"container missing": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{}}
			snap := &fakeSnapshotBackend{}
			return autoInferUpdater(&listingDocker{fakeDocker: fd}, snap), fd, snap
		},
		"list error": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")}}
			snap := &fakeSnapshotBackend{}
			return autoInferUpdater(&listingDocker{fakeDocker: fd, listErr: errors.New("boom")}, snap), fd, snap
		},
		"other container vanished": func() (*Updater, *fakeDocker, *fakeSnapshotBackend) {
			fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr")}}
			snap := &fakeSnapshotBackend{}
			ld := &listingDocker{fakeDocker: fd, running: []docker.Container{{ID: "gone", Name: "gone"}}}
			return autoInferUpdater(ld, snap), fd, snap
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			u, fd, snap := build()
			if target, err := u.InferSnapshotTarget(context.Background(), "s-id"); err == nil {
				t.Fatalf("inferred %q, want a refusal", target)
			}
			assertNoMutation(t, fd, snap)
		})
	}
}

// TestZFSNewerForeignSnapshot_BlocksRollback wires the real ZFS backend:
// a TrueNAS periodic snapshot appears during the update window, health
// fails, and the rollback must not run `zfs rollback` (with or without
// -r); the update is reported as failed. U10d turns the restore error
// into a distinct rollback_failed outcome.
func TestZFSNewerForeignSnapshot_BlocksRollback(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"old-id": sampleInspect("old-id", "sonarr", "example.com/sonarr:1.0"),
	}}
	fd.healthTimeline = func(int) docker.HealthStatus { return docker.HealthUnhealthy }
	r := snapshot.NewFakeRunner()
	z := snapshot.NewZFS(r)
	z.Now = func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) }
	id := "tank/apps@bulwark-sonarr-20260501T000000Z"
	r.On("zfs list -H -p -d 1 -t snapshot,bookmark -o name,createtxg -s createtxg tank/apps",
		[]byte(id+"\t10\ntank/apps@auto-2026-05-01_00-00\t11\n"), nil)
	u := &Updater{
		Docker:          fd,
		Snapshots:       z,
		StartupGrace:    time.Millisecond,
		StabilityWindow: time.Millisecond,
		HealthInterval:  time.Millisecond,
		HealthTimeout:   50 * time.Millisecond,
	}
	res := u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:1.1",
		ApplyOptions{SnapshotTarget: "tank/apps", SnapshotLabel: "sonarr"})
	if res.Err == nil {
		t.Fatal("want the update reported as failed")
	}
	if res.SnapshotID != id {
		t.Fatalf("SnapshotID = %q, want %q", res.SnapshotID, id)
	}
	for _, c := range r.Calls() {
		if strings.HasPrefix(c, "zfs rollback") || strings.HasPrefix(c, "zfs destroy") {
			t.Fatalf("snapshot state changed despite a newer foreign snapshot: %v", r.Calls())
		}
	}
}

// sharerAfterPull starts a second container on the same dataset once an
// op with the prefix after (default "pull") has happened.
type sharerAfterPull struct {
	*listingDocker
	late  docker.Container
	after string
}

func (s *sharerAfterPull) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	after := s.after
	if after == "" {
		after = "pull"
	}
	for _, op := range s.ops {
		if strings.HasPrefix(op, after) {
			return append(append([]docker.Container(nil), s.running...), s.late), nil
		}
	}
	return s.running, nil
}

func TestAutoInfer_RecheckBeforeSnapshot(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr"),
		"r-id": bindInspect("r-id", "radarr", "/mnt/tank/apps/radarr"),
	}}
	ld := &sharerAfterPull{
		listingDocker: &listingDocker{fakeDocker: fd, running: []docker.Container{{ID: "s-id", Name: "sonarr"}}},
		late:          docker.Container{ID: "r-id", Name: "radarr"},
	}
	snap := &fakeSnapshotBackend{}
	res := applyInferred(t, autoInferUpdater(ld, snap), "s-id", "example.com/sonarr:1.1", "sonarr")
	if !errors.Is(res.Err, detect.ErrSharedTarget) {
		t.Fatalf("err = %v, want ErrSharedTarget on re-check", res.Err)
	}
	if len(snap.snapshots) != 0 {
		t.Fatalf("snapshot taken: %v", snap.snapshots)
	}
	for _, op := range fd.ops {
		if strings.HasPrefix(op, "stop") || strings.HasPrefix(op, "rename") {
			t.Fatalf("container mutated: %v", fd.ops)
		}
	}
}

// opsLister lists the running containers the fake's op log implies:
// initial ones, plus any started, minus any stopped or removed. late
// joins once an op with the prefix lateAfter has happened; listErrAfter
// makes every list after that op fail.
type opsLister struct {
	*fakeDocker
	initial      []string
	late         string
	lateAfter    string
	listErrAfter string
}

func (o *opsLister) ListContainers(context.Context, bool) ([]docker.Container, error) {
	running := map[string]bool{}
	for _, id := range o.initial {
		running[id] = true
	}
	var order []string
	order = append(order, o.initial...)
	for _, op := range o.ops {
		if o.listErrAfter != "" && strings.HasPrefix(op, o.listErrAfter) {
			return nil, errors.New("daemon unavailable")
		}
		if o.late != "" && strings.HasPrefix(op, o.lateAfter) && !running[o.late] {
			running[o.late] = true
			order = append(order, o.late)
		}
		verb, id, _ := strings.Cut(op, ":")
		switch verb {
		case "start":
			if !running[id] {
				order = append(order, id)
			}
			running[id] = true
		case "stop", "remove":
			running[id] = false
		}
	}
	var out []docker.Container
	for _, id := range order {
		if running[id] {
			running[id] = false // once
			out = append(out, docker.Container{ID: id, Name: strings.TrimPrefix(o.containers[id].Name, "/")})
		}
	}
	return out, nil
}

// rollbackFixture: sonarr has tank/apps to itself when the update starts;
// the new container (bound to the same dataset) fails its health check,
// so the update rolls back. The guard only passes if the stopped old and
// removed new containers are left out of the check.
func rollbackFixture(lister func(*fakeDocker) *opsLister) (*Updater, *fakeDocker, *fakeSnapshotBackend) {
	fd := &fakeDocker{containers: map[string]*docker.ContainerInspect{
		"s-id": bindInspect("s-id", "sonarr", "/mnt/tank/apps/sonarr"),
		"r-id": bindInspect("r-id", "radarr", "/mnt/tank/apps/radarr"),
	}}
	fd.healthTimeline = func(int) docker.HealthStatus { return docker.HealthUnhealthy }
	fd.healthByID = map[string]docker.HealthStatus{"s-id": docker.HealthHealthy} // the restarted old container
	ol := lister(fd)
	ol.fakeDocker = fd
	ol.initial = []string{"s-id"}
	snap := &fakeSnapshotBackend{}
	return autoInferUpdater(&bindingCreates{ol}, snap), fd, snap
}

// bindingCreates gives the new container the old one's binds, as a real
// recreate does.
type bindingCreates struct{ *opsLister }

func (b *bindingCreates) CreateContainer(ctx context.Context, name string, cfg docker.CreateContainerConfig) (string, error) {
	id, err := b.fakeDocker.CreateContainer(ctx, name, cfg)
	if err == nil {
		b.containers[id].HostConfig = json.RawMessage(`{"Mounts":[{"Type":"bind","Source":"/mnt/tank/apps/sonarr","Target":"/config"}]}`)
	}
	return id, err
}

func assertLeftStopped(t *testing.T, res Result, fd *fakeDocker, snap *fakeSnapshotBackend) {
	t.Helper()
	if res.Outcome != OutcomeRollbackFailed || !errors.Is(res.Err, ErrRollbackFailed) {
		t.Fatalf("outcome = %v, err = %v; want rollback_failed", res.Outcome, res.Err)
	}
	if len(snap.snapshots) != 1 || len(snap.restored) != 0 || len(snap.destroyed) != 0 {
		t.Fatalf("snapshots %v restored %v destroyed %v; want one taken, kept, not restored",
			snap.snapshots, snap.restored, snap.destroyed)
	}
	if slices.Contains(fd.ops, "start:s-id") {
		t.Fatalf("old container started on unrestored data: %v", fd.ops)
	}
	if strings.Contains(res.Err.Error(), "by hand before starting it") || strings.Contains(res.Err.Error(), "stop every container") || strings.Contains(res.Err.Error(), "stop them") {
		t.Fatalf("err tells the operator to restore unconditionally: %v", res.Err)
	}
}

// A container that starts on the inferred dataset after the snapshot was
// taken makes the rollback refuse the restore: restoring would revert
// radarr's data while it runs. The outcome is rollback_failed, the old
// container stays stopped and the snapshot is kept; the message warns
// against restoring while others use the dataset and gives no recipe.
func TestAutoInfer_RecheckBeforeRestore(t *testing.T) {
	u, fd, snap := rollbackFixture(func(*fakeDocker) *opsLister {
		return &opsLister{late: "r-id", lateAfter: "start:new-"}
	})
	res := applyInferred(t, u, "s-id", "example.com/sonarr:1.1", "sonarr")
	assertLeftStopped(t, res, fd, snap)
	if !errors.Is(res.Err, detect.ErrSharedTarget) || !strings.Contains(res.Err.Error(), "radarr") ||
		!strings.Contains(res.Err.Error(), "Do not restore it:") {
		t.Fatalf("err = %v, want the shared-dataset refusal naming radarr", res.Err)
	}
}

// A guard that cannot run (the daemon stops answering list calls) also
// refuses, and says the check could not be made.
func TestAutoInfer_RecheckBeforeRestore_ListFails(t *testing.T) {
	u, fd, snap := rollbackFixture(func(*fakeDocker) *opsLister {
		return &opsLister{listErrAfter: "remove:new-"}
	})
	res := applyInferred(t, u, "s-id", "example.com/sonarr:1.1", "sonarr")
	assertLeftStopped(t, res, fd, snap)
	if !strings.Contains(res.Err.Error(), "re-check refused or could not run") || !strings.Contains(res.Err.Error(), "daemon unavailable") {
		t.Fatalf("err = %v, want the could-not-check refusal", res.Err)
	}
}

// Control: with the dataset still exclusive, the guard lets the restore
// run and the old container comes back. This also needs the stopped old
// and removed new containers (both on the dataset) to be left out.
func TestAutoInfer_RecheckBeforeRestore_ExclusiveRestores(t *testing.T) {
	u, fd, snap := rollbackFixture(func(*fakeDocker) *opsLister { return &opsLister{} })
	res := applyInferred(t, u, "s-id", "example.com/sonarr:1.1", "sonarr")
	if res.Outcome != OutcomeRolledBack {
		t.Fatalf("outcome = %v, err = %v; want rolled_back", res.Outcome, res.Err)
	}
	if len(snap.restored) != 1 {
		t.Fatalf("restored = %v, want the snapshot restored", snap.restored)
	}
	if !slices.Contains(fd.ops, "start:s-id") {
		t.Fatalf("old container not restarted: %v", fd.ops)
	}
}
