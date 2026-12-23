package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

const (
	ndParentImg = "example.com/app:1"
	ndTarget    = "example.com/app:2"
	ndDepImg    = "example.com/sidecar:1"
)

// ndFixture is a parent "app" (p-id) with one dependent "sidecar" (d-id)
// that joins its network namespace.
func ndFixture(depRunning bool) (*Updater, *fakeDocker) {
	resetVerified()
	parent := sampleInspect("p-id", "app", ndParentImg)
	dep := sampleInspect("d-id", "sidecar", ndDepImg)
	dep.Running = depRunning
	dep.HostConfig = json.RawMessage(`{"NetworkMode":"container:p-id"}`)
	fd := &fakeDocker{
		containers: map[string]*docker.ContainerInspect{"p-id": parent, "d-id": dep},
		listed: []docker.Container{
			{ID: "p-id", Name: "app", NetworkMode: "default"},
			{ID: "d-id", Name: "sidecar", NetworkMode: "container:p-id"},
			{ID: "x-id", Name: "unrelated", NetworkMode: "bridge"},
		},
		imageIDs: map[string]string{ndDepImg: dep.Image},
	}
	// the list reports each container's live state, as the engine does
	fd.listFn = func(int) []docker.Container {
		out := append([]docker.Container(nil), fd.listed...)
		for i := range out {
			if c, ok := fd.containers[out[i].ID]; ok && out[i].State == "" {
				out[i].State = "exited"
				if c.Running {
					out[i].State = "running"
				}
			}
		}
		return out
	}
	fd.stopClears = true
	u := &Updater{Docker: fd, StartupGrace: time.Millisecond, HealthInterval: time.Millisecond, HealthTimeout: 100 * time.Millisecond}
	return u, fd
}

func ndApply(u *Updater) Result {
	return u.ApplyWithOptions(context.Background(), "p-id", ndTarget, ApplyOptions{})
}

func opIndex(ops []string, want string) int {
	for i, o := range ops {
		if o == want {
			return i
		}
	}
	return -1
}

func lastOpIndex(ops []string, want string) int {
	for i := len(ops) - 1; i >= 0; i-- {
		if ops[i] == want {
			return i
		}
	}
	return -1
}

func TestNetDeps_RecreatedOnNewParent(t *testing.T) {
	u, fd := ndFixture(true)
	res := ndApply(u)
	if res.Err != nil || res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if len(res.Dependents) != 1 {
		t.Fatalf("Dependents = %+v", res.Dependents)
	}
	d := res.Dependents[0]
	if d.Name != "sidecar" || d.OldID != "d-id" || d.NewID != "new-sidecar" || !d.Restarted {
		t.Errorf("dependent result = %+v", d)
	}
	// create body of the dependent points at the new parent
	var got string
	for _, c := range fd.createCfgs {
		var hc struct{ NetworkMode string }
		_ = json.Unmarshal(c.HostConfig, &hc)
		if strings.HasPrefix(hc.NetworkMode, "container:") {
			got = hc.NetworkMode
		}
	}
	if got != "container:new-app" {
		t.Errorf("dependent NetworkMode = %q, want container:new-app", got)
	}
	for _, w := range []string{"stop:d-id", "rename:d-id->sidecar-bulwark-old", "create:sidecar", "start:new-sidecar", "remove:d-id", "remove:p-id"} {
		if opIndex(fd.ops, w) < 0 {
			t.Errorf("missing op %s in %v", w, fd.ops)
		}
	}
	if opIndex(fd.ops, "start:new-app") > opIndex(fd.ops, "create:sidecar") {
		t.Errorf("dependent recreated before the new parent started: %v", fd.ops)
	}
	if opIndex(fd.ops, "remove:p-id") < opIndex(fd.ops, "start:new-sidecar") {
		t.Errorf("old parent removed before dependents were re-attached: %v", fd.ops)
	}
}

func TestNetDeps_StoppedDependentRecreatedNotStarted(t *testing.T) {
	u, fd := ndFixture(false)
	res := ndApply(u)
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
	if opIndex(fd.ops, "create:sidecar") < 0 {
		t.Errorf("stopped dependent not recreated: %v", fd.ops)
	}
	if opIndex(fd.ops, "start:new-sidecar") >= 0 || res.Dependents[0].Restarted {
		t.Errorf("stopped dependent was started: %v", fd.ops)
	}
}

func TestNetDeps_DependentHealthFailureRollsParentBack(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-sidecar": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s rolledBack %v err %v\nops %v", res.Outcome, res.RolledBack, res.Err, fd.ops)
	}
	if !strings.Contains(res.Err.Error(), "shared-network dependent sidecar") {
		t.Errorf("err = %v", res.Err)
	}
	for _, w := range []string{"remove:new-sidecar", "rename:d-id->sidecar", "remove:new-app", "rename:p-id->app"} {
		if opIndex(fd.ops, w) < 0 {
			t.Errorf("missing op %s in %v", w, fd.ops)
		}
	}
	// the old dependent is restarted after the old parent is back
	if lastOpIndex(fd.ops, "start:d-id") < lastOpIndex(fd.ops, "start:p-id") {
		t.Errorf("old dependent not restarted after the parent: %v", fd.ops)
	}
	if opIndex(fd.ops, "remove:d-id") >= 0 {
		t.Errorf("old dependent removed on a failed update: %v", fd.ops)
	}
}

func TestNetDeps_UndoFailureIsRollbackFailed(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-sidecar": docker.HealthUnhealthy}
	fd.failurePoints = map[string]error{"remove:new-sidecar": errors.New("busy")}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !errors.Is(res.Err, ErrRollbackFailed) {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
	if !strings.Contains(res.Err.Error(), "sidecar") {
		t.Errorf("err does not name the dependent: %v", res.Err)
	}
}

func TestNetDeps_ParentHealthFailureRestartsDependents(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
	if opIndex(fd.ops, "create:sidecar") >= 0 {
		t.Errorf("dependent recreated though the parent failed: %v", fd.ops)
	}
	stop, start := lastOpIndex(fd.ops, "stop:d-id"), lastOpIndex(fd.ops, "start:d-id")
	if stop < 0 || start < stop || start < lastOpIndex(fd.ops, "start:p-id") {
		t.Errorf("dependent not restarted after rollback: %v", fd.ops)
	}
}

func TestNetDeps_RestartFailureIsRollbackFailed(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	fd.failurePoints = map[string]error{"start:d-id": errors.New("no netns")}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !errors.Is(res.Err, ErrRollbackFailed) {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

func TestNetDeps_StopFailedRestoredDependentRestartFailure(t *testing.T) {
	u, fd := ndFixture(true)
	// The parent was stopped (the rename after it failed): its netns died.
	fd.failurePoints = map[string]error{"rename:p-id": errors.New("rename boom"), "start:d-id": errors.New("no netns")}
	u.stopSettle = time.Millisecond
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

// A failed stop may still have taken the parent down; recoverBeforeCreate
// restarts it under the same ID but in a new network namespace, so the
// dependents must be restarted even though the parent "still runs".
func TestNetDeps_StopFailedRestartsDependents(t *testing.T) {
	u, fd := ndFixture(true)
	fd.failurePoints = map[string]error{"stop:p-id": errors.New("stop boom")}
	u.stopSettle = time.Millisecond
	res := ndApply(u)
	if res.Outcome != OutcomeStopFailedRestored {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
	if lastOpIndex(fd.ops, "start:d-id") < 0 {
		t.Errorf("dependent not restarted after a failed parent stop: %v", fd.ops)
	}
}

func TestNetDeps_RenameFailedRestoredRestartsDependents(t *testing.T) {
	u, fd := ndFixture(true)
	fd.failurePoints = map[string]error{"rename:p-id": errors.New("rename boom")}
	u.stopSettle = time.Millisecond
	res := ndApply(u)
	if res.Outcome != OutcomeStopFailedRestored {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
	if lastOpIndex(fd.ops, "start:d-id") < 0 {
		t.Errorf("dependent not restarted: %v", fd.ops)
	}
}

func TestNetDeps_PreflightRefusals(t *testing.T) {
	cases := map[string]func(fd *fakeDocker){
		"list error": func(fd *fakeDocker) { fd.failurePoints = map[string]error{"list": errors.New("boom")} },
		"leftover dependent": func(fd *fakeDocker) {
			fd.listed[1].Name = "sidecar-bulwark-old"
		},
		"leftover name collision": func(fd *fakeDocker) {
			fd.listed = append(fd.listed, docker.Container{ID: "o-id", Name: "sidecar-bulwark-old", NetworkMode: "bridge"})
		},
		"dependent inspect error": func(fd *fakeDocker) {
			delete(fd.containers, "d-id")
		},
		"image moved": func(fd *fakeDocker) { fd.imageIDs[ndDepImg] = "sha256:other" },
		"image gone":  func(fd *fakeDocker) { delete(fd.imageIDs, ndDepImg) },
		"crash-looping dependent": func(fd *fakeDocker) {
			fd.containers["d-id"].Restarting = true
		},
		// between restarts the engine reports a crash loop as running
		"recently restarted by policy": func(fd *fakeDocker) {
			fd.containers["d-id"].RestartCount = 3
			fd.containers["d-id"].StartedAt = time.Now().Add(-2 * time.Second)
		},
		// a manual or autoheal restart resets RestartCount to 0
		"recently started, count reset": func(fd *fakeDocker) {
			fd.containers["d-id"].StartedAt = time.Now().Add(-2 * time.Second)
		},
		"unhealthy dependent": func(fd *fakeDocker) {
			fd.healthByID = map[string]docker.HealthStatus{"d-id": docker.HealthUnhealthy}
		},
		"dependent health still starting": func(fd *fakeDocker) {
			fd.healthByID = map[string]docker.HealthStatus{"d-id": docker.HealthStarting}
		},
		"auto-remove dependent": func(fd *fakeDocker) {
			fd.containers["d-id"].HostConfig = json.RawMessage(`{"NetworkMode":"container:p-id","AutoRemove":true}`)
		},
		"nested dependent": func(fd *fakeDocker) {
			fd.listed = append(fd.listed, docker.Container{ID: "g-id", Name: "grandchild", NetworkMode: "container:d-id"})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			u, fd := ndFixture(true)
			mutate(fd)
			res := ndApply(u)
			if !res.DependentsBlocked || !errors.Is(res.Err, ErrDependentsUnverifiable) || res.Outcome != OutcomeFailed {
				t.Fatalf("blocked=%v outcome=%s err=%v", res.DependentsBlocked, res.Outcome, res.Err)
			}
			for _, o := range fd.ops {
				if strings.HasPrefix(o, "pull:") || strings.HasPrefix(o, "stop:") || strings.HasPrefix(o, "create:") {
					t.Errorf("side effect %q ran despite the refusal: %v", o, fd.ops)
				}
			}
		})
	}
}

func TestNetDeps_MatchesParentByName(t *testing.T) {
	u, fd := ndFixture(true)
	fd.listed[1].NetworkMode = "container:app"
	res := ndApply(u)
	if res.Outcome != OutcomeApplied || len(res.Dependents) != 1 {
		t.Fatalf("outcome %s deps %v err %v", res.Outcome, res.Dependents, res.Err)
	}
}

const ndHexID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ndProcRoot writes a fake /proc/self/mountinfo mounting ownerID's files.
func ndProcRoot(t *testing.T, ownerID string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	mi := "22 21 0:20 / /proc rw - proc proc rw\n" +
		"480 470 8:1 /var/lib/docker/containers/" + ownerID + "/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n" +
		"481 470 8:1 /var/lib/docker/containers/" + ownerID + "/hosts /etc/hosts rw - ext4 /dev/sda1 rw\n"
	if err := os.WriteFile(filepath.Join(root, "self", "mountinfo"), []byte(mi), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// ndHexFixture is ndFixture with the parent's ID a real-looking 64-hex ID.
func ndHexFixture() (*Updater, *fakeDocker) {
	u, fd := ndFixture(true)
	p := fd.containers["p-id"]
	p.ID = ndHexID
	fd.containers[ndHexID] = p
	fd.listed[0].ID = ndHexID
	fd.listed[1].NetworkMode = "container:" + ndHexID
	fd.containers["d-id"].HostConfig = json.RawMessage(`{"NetworkMode":"container:` + ndHexID + `"}`)
	return u, fd
}

func TestReadNetnsOwner(t *testing.T) {
	if got := readNetnsOwner(ndProcRoot(t, ndHexID)); got != ndHexID {
		t.Errorf("owner = %q", got)
	}
	if got := readNetnsOwner(t.TempDir()); got != "" {
		t.Errorf("unreadable mountinfo gave %q", got)
	}
}

func TestNetDeps_BulwarkSharingParentsNetnsRefuses(t *testing.T) {
	u, fd := ndHexFixture()
	u.procRoot = ndProcRoot(t, ndHexID) // bulwark is a dependent of (or is) the parent
	res := u.ApplyWithOptions(context.Background(), ndHexID, ndTarget, ApplyOptions{})
	if !res.DependentsBlocked || !errors.Is(res.Err, ErrDependentsUnverifiable) || !strings.Contains(res.Err.Error(), "bulwark's own container") || !strings.Contains(res.Err.Error(), "by hand") {
		t.Fatalf("blocked=%v err=%v", res.DependentsBlocked, res.Err)
	}
	for _, o := range fd.ops {
		if strings.HasPrefix(o, "pull:") || strings.HasPrefix(o, "stop:") {
			t.Errorf("side effect %q ran: %v", o, fd.ops)
		}
	}
	// another container's netns, or none readable: no refusal
	u2, _ := ndHexFixture()
	u2.procRoot = ndProcRoot(t, strings.Repeat("a", 64))
	if res := u2.ApplyWithOptions(context.Background(), ndHexID, ndTarget, ApplyOptions{}); res.DependentsBlocked {
		t.Errorf("unrelated netns owner blocked: %v", res.Err)
	}
	u3, _ := ndHexFixture()
	u3.procRoot = t.TempDir()
	if res := u3.ApplyWithOptions(context.Background(), ndHexID, ndTarget, ApplyOptions{}); res.DependentsBlocked {
		t.Errorf("unreadable mountinfo blocked: %v", res.Err)
	}
}

func TestNetDeps_LostRenameAckUndone(t *testing.T) {
	u, fd := ndFixture(true)
	fd.lostAck = map[string]bool{"rename:d-id->sidecar-bulwark-old": true}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if got := fd.containers["d-id"].Name; got != "/sidecar" {
		t.Errorf("old dependent left as %s", got)
	}
}

func TestNetDeps_LostRenameAckAndRenameBackFailIsRollbackFailed(t *testing.T) {
	u, fd := ndFixture(true)
	// The first rename is applied but its ack is lost; the rename back errors.
	fd.lostAck = map[string]bool{"rename:d-id->sidecar-bulwark-old": true}
	fd.failurePoints = map[string]error{"rename:d-id->sidecar": errors.New("busy")}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !errors.Is(res.Err, ErrRollbackFailed) {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

func TestNetDeps_LostCreateAckUndone(t *testing.T) {
	u, fd := ndFixture(true)
	fd.failurePoints = map[string]error{"create:sidecar": errors.New("timeout")}
	fd.lostAck = map[string]bool{"create:sidecar": true}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "remove:new-sidecar") < 0 {
		t.Errorf("container created behind the lost ack not removed: %v", fd.ops)
	}
	if got := fd.containers["d-id"].Name; got != "/sidecar" {
		t.Errorf("old dependent left as %s", got)
	}
	if opIndex(fd.ops, "remove:new-sidecar") > opIndex(fd.ops, "rename:d-id->sidecar") {
		t.Errorf("name freed after the rename back: %v", fd.ops)
	}
}

// ndLatecomer lists a container "latecomer" joined to the parent from the
// given ListContainers call on.
func ndLatecomer(fd *fakeDocker, from int) {
	base := append([]docker.Container(nil), fd.listed...)
	late := sampleInspect("n-id", "latecomer", "example.com/late:1")
	late.Running = true
	fd.containers["n-id"] = late
	fd.listFn = func(call int) []docker.Container {
		if call < from {
			return base
		}
		return append(append([]docker.Container(nil), base...), docker.Container{ID: "n-id", Name: "latecomer", NetworkMode: "container:p-id", State: "running"})
	}
}

// A container that joins after the pre-flight but before the parent stops
// is refused up front: nothing is touched.
func TestNetDeps_JoinerBeforeStopBlocksUntouched(t *testing.T) {
	u, fd := ndFixture(true)
	ndLatecomer(fd, 2)
	res := ndApply(u)
	if !res.DependentsBlocked || !errors.Is(res.Err, ErrDependentsUnverifiable) || !strings.Contains(res.Err.Error(), "latecomer") {
		t.Fatalf("outcome %s blocked=%v err %v", res.Outcome, res.DependentsBlocked, res.Err)
	}
	for _, o := range fd.ops {
		if strings.HasPrefix(o, "stop:") || strings.HasPrefix(o, "rename:") || strings.HasPrefix(o, "create:") {
			t.Errorf("side effect %q ran: %v", o, fd.ops)
		}
	}
}

// A dependent that starts crash-looping during the hook or pull is held
// before the parent is stopped.
func TestNetDeps_DependentCrashLoopingBeforeStopBlocksUntouched(t *testing.T) {
	u, fd := ndFixture(true)
	base := fd.listFn
	fd.listFn = func(n int) []docker.Container {
		out := base(n)
		if n < 2 {
			return out
		}
		for i := range out {
			if out[i].ID == "d-id" {
				out[i].State = "restarting"
			}
		}
		return out
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !errors.Is(res.Err, ErrDependentsUnverifiable) || !strings.Contains(res.Err.Error(), "restarted since the pre-flight") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	for _, o := range fd.ops {
		if strings.HasPrefix(o, "stop:") || strings.HasPrefix(o, "rename:") || strings.HasPrefix(o, "create:") {
			t.Errorf("side effect %q ran: %v", o, fd.ops)
		}
	}
}

// A dependent restarted by its policy during the hook or pull (it reads
// "running" again by the pre-stop re-list) is held before the parent stop.
func TestNetDeps_DependentRestartedSincePreflightBlocksUntouched(t *testing.T) {
	u, fd := ndFixture(true)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.containers["d-id"].RestartCount++
		}
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "restarted since the pre-flight") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "stop:p-id") >= 0 {
		t.Errorf("parent stopped: %v", fd.ops)
	}
}

// A dependent removed between the pre-stop re-list and its re-inspect (the
// list is stale, the inspect 404s) holds the update with nothing touched.
func TestNetDeps_DependentGoneAtPreStopInspectBlocksUntouched(t *testing.T) {
	u, fd := ndFixture(true)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			delete(fd.containers, "d-id")
		}
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "left the network") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "stop:p-id") >= 0 {
		t.Errorf("parent stopped: %v", fd.ops)
	}
}

// A dependent restarted by hand or by a tool (autoheal, compose up) during
// the hook or pull has RestartCount reset to 0: the changed start time still
// holds the update before the parent stop.
func TestNetDeps_DependentManuallyRestartedSincePreflightBlocks(t *testing.T) {
	u, fd := ndFixture(true)
	fd.containers["d-id"].RestartCount = 5
	fd.containers["d-id"].StartedAt = time.Now().Add(-time.Hour)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.containers["d-id"].RestartCount = 0
			fd.containers["d-id"].StartedAt = time.Now().Add(-30 * time.Minute)
		}
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "restarted since the pre-flight") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "stop:p-id") >= 0 {
		t.Errorf("parent stopped: %v", fd.ops)
	}
}

// A dependent turning unhealthy during the hook or pull is held before the
// parent stop.
func TestNetDeps_DependentUnhealthyAtPreStopBlocks(t *testing.T) {
	u, fd := ndFixture(true)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.healthByID = map[string]docker.HealthStatus{"d-id": docker.HealthUnhealthy}
		}
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "health check is unhealthy") || !strings.Contains(res.Err.Error(), "update the parent by hand") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "stop:p-id") >= 0 {
		t.Errorf("parent stopped: %v", fd.ops)
	}
}

// The start-time window uses the updater's clock, not the wall clock.
func TestNetDeps_StartWindowUsesUpdaterClock(t *testing.T) {
	u, fd := ndFixture(true)
	started := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fd.containers["d-id"].StartedAt = started
	u.Now = func() time.Time { return started.Add(10 * time.Second) }
	// bounded: without the fix the frozen clock would stall the health wait
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if res := u.ApplyWithOptions(ctx, "p-id", ndTarget, ApplyOptions{}); !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "started less than") {
		t.Fatalf("outcome %s blocked=%v err %v", res.Outcome, res.DependentsBlocked, res.Err)
	}
}

// A restart long ago is not a crash loop: the update proceeds.
func TestNetDeps_OldPolicyRestartIsNotACrashLoop(t *testing.T) {
	u, fd := ndFixture(true)
	fd.containers["d-id"].RestartCount = 5
	fd.containers["d-id"].StartedAt = time.Now().Add(-time.Hour)
	res := ndApply(u)
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
}

// A dependent removed during the hook or pull: the prepared set is stale, so
// the update is held before the parent is stopped.
func TestNetDeps_DependentGoneBeforeStopBlocksUntouched(t *testing.T) {
	u, fd := ndFixture(true)
	base := fd.listFn
	fd.listFn = func(n int) []docker.Container {
		out := base(n)
		if n < 2 {
			return out
		}
		kept := out[:0]
		for _, c := range out {
			if c.ID != "d-id" {
				kept = append(kept, c)
			}
		}
		return kept
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !errors.Is(res.Err, ErrDependentsUnverifiable) || !strings.Contains(res.Err.Error(), "left the network") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	for _, o := range fd.ops {
		if strings.HasPrefix(o, "stop:") || strings.HasPrefix(o, "rename:") || strings.HasPrefix(o, "create:") {
			t.Errorf("side effect %q ran: %v", o, fd.ops)
		}
	}
}

// A joiner that appears between the pre-stop check and the final re-check
// loses its netns at the parent stop: it must be restarted after the rollback.
func TestNetDeps_MidUpdateJoinerFailsAndRollsBack(t *testing.T) {
	u, fd := ndFixture(true)
	ndLatecomer(fd, 3)
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack || !strings.Contains(res.Err.Error(), "latecomer") {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "remove:new-sidecar") < 0 || opIndex(fd.ops, "rename:d-id->sidecar") < 0 {
		t.Errorf("dependent not undone: %v", fd.ops)
	}
	for _, r := range fd.removed {
		if r == "p-id" || r == "d-id" {
			t.Errorf("old container %s removed despite the race: %v", r, fd.ops)
		}
	}
	stop, start := lastOpIndex(fd.ops, "stop:n-id"), lastOpIndex(fd.ops, "start:n-id")
	if stop < 0 || start < stop || start < lastOpIndex(fd.ops, "start:p-id") {
		t.Errorf("latecomer not restarted after the parent rollback: %v", fd.ops)
	}
}

func TestNetDeps_MidUpdateJoinerRestartFailureIsRollbackFailed(t *testing.T) {
	u, fd := ndFixture(true)
	ndLatecomer(fd, 3)
	fd.failurePoints = map[string]error{"start:n-id": errors.New("no netns")}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !strings.Contains(res.Err.Error(), "latecomer") {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

// The parent's pull can move a tag the dependent shares: recreating it would
// silently put it on a new image.
func TestNetDeps_ImageMovedByPullFailsAndRollsBack(t *testing.T) {
	u, fd := ndFixture(true)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 { // after the pull
			fd.imageIDs[ndDepImg] = "sha256:moved"
		}
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack || !strings.Contains(res.Err.Error(), "different image") {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "create:sidecar") >= 0 {
		t.Errorf("dependent recreated on a moved image: %v", fd.ops)
	}
	if len(res.Dependents) != 0 {
		t.Errorf("dependents reported: %+v", res.Dependents)
	}
}

// A dependent started during the pull must not be left stopped.
func TestNetDeps_DependentStartedDuringPullHolds(t *testing.T) {
	u, fd := ndFixture(false)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.containers["d-id"].Running = true
			fd.containers["d-id"].StartedAt = time.Now()
		}
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "restarted since the pre-flight") {
		t.Fatalf("outcome %s blocked=%v err %v", res.Outcome, res.DependentsBlocked, res.Err)
	}
	if opIndex(fd.ops, "stop:p-id") >= 0 {
		t.Errorf("parent stopped: %v", fd.ops)
	}
}

// A dependent stopped at the pre-flight and stopped again at the pre-stop
// re-check is not started by the update, whatever it did in between: no hold.
func TestNetDeps_StoppedDependentThatRanInBetweenDoesNotHold(t *testing.T) {
	u, fd := ndFixture(false)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.containers["d-id"].StartedAt = time.Now().Add(-time.Minute)
			fd.containers["d-id"].RestartCount = 2
		}
	}
	if res := ndApply(u); res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
}

// The pre-stop list says running but the inspect a moment later says
// exited (started during the pull, then crashed): the update would start it,
// so the changed start time holds.
func TestNetDeps_ListRunningInspectExitedAtPreStopHolds(t *testing.T) {
	u, fd := ndFixture(false)
	base := fd.listFn
	fd.listFn = func(n int) []docker.Container {
		out := base(n)
		if n == 2 {
			for i := range out {
				if out[i].ID == "d-id" {
					out[i].State = "running"
				}
			}
			fd.containers["d-id"].StartedAt = time.Now()
		}
		return out
	}
	res := ndApply(u)
	if !res.DependentsBlocked || opIndex(fd.ops, "start:new-sidecar") >= 0 {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
}

// A dependent stopped at both checks but started before the repoint is
// still started on the new parent, not left stopped.
func TestNetDeps_DependentStartedAfterPreStopIsStarted(t *testing.T) {
	u, fd := ndFixture(false)
	// inspects of d-id: pre-flight (0), pre-stop (1), repoint (2)
	fd.inspectMutate = func(id string, n int, c *docker.ContainerInspect) {
		if id == "d-id" && n >= 2 {
			c.Running = true
		}
	}
	res := ndApply(u)
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "start:new-sidecar") < 0 || !res.Dependents[0].Restarted {
		t.Errorf("dependent left stopped: %v / %+v", fd.ops, res.Dependents)
	}
}

// A dependent running at the pre-flight that stopped during the hook or
// pull (a crash under restart policy "no", or docker stop) is not started
// again by the update: held before the parent stop.
func TestNetDeps_DependentStoppedSincePreflightHolds(t *testing.T) {
	u, fd := ndFixture(true)
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.containers["d-id"].Running = false
		}
	}
	res := ndApply(u)
	if !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "stopped since the pre-flight") {
		t.Fatalf("outcome %s blocked=%v err %v\nops %v", res.Outcome, res.DependentsBlocked, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "stop:p-id") >= 0 || opIndex(fd.ops, "start:new-sidecar") >= 0 {
		t.Errorf("side effects ran: %v", fd.ops)
	}
}

// A running dependent with no readable start time holds (fail closed).
func TestNetDeps_RunningDependentWithoutStartTimeHolds(t *testing.T) {
	u, fd := ndFixture(true)
	fd.containers["d-id"].StartedAt = time.Time{}
	if res := ndApply(u); !res.DependentsBlocked || !strings.Contains(res.Err.Error(), "start time is unknown") {
		t.Fatalf("outcome %s blocked=%v err %v", res.Outcome, res.DependentsBlocked, res.Err)
	}
}

// The restarted dependent must pass its health wait, not just run.
func TestNetDeps_RestartedDependentMustBeHealthy(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	// healthy at the pre-flight; unhealthy once restarted by the rollback
	fd.hook = func(op string) {
		if op == "start:d-id" {
			fd.healthByID["d-id"] = docker.HealthUnhealthy
		}
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !strings.Contains(res.Err.Error(), "sidecar") {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

// A cancelled context during the pre-flight is not a dependents hold.
func TestNetDeps_CancelledPreflightIsNotABlock(t *testing.T) {
	u, fd := ndFixture(true)
	fd.failurePoints = map[string]error{"list": context.Canceled}
	res := ndApply(u)
	if res.DependentsBlocked || !errors.Is(res.Err, context.Canceled) || res.Outcome == OutcomeApplied {
		t.Fatalf("blocked=%v outcome %s err %v", res.DependentsBlocked, res.Outcome, res.Err)
	}
}

func TestNetDeps_MidUpdateDependentRunningAgainFails(t *testing.T) {
	u, fd := ndFixture(true)
	fd.listFn = func(call int) []docker.Container {
		l := append([]docker.Container(nil), fd.listed...)
		if call > 1 {
			l[1].State = "running"
		}
		return l
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
}

func TestNetDeps_MidUpdateJoinerWithoutDependentsFails(t *testing.T) {
	u, fd := ndFixture(true)
	fd.listed = []docker.Container{{ID: "p-id", Name: "app", NetworkMode: "default"}}
	delete(fd.containers, "d-id")
	fd.containers["n-id"] = sampleInspect("n-id", "latecomer", "example.com/late:1") // stopped
	fd.listFn = func(call int) []docker.Container {
		if call < 3 {
			return fd.listed
		}
		return append(append([]docker.Container(nil), fd.listed...), docker.Container{ID: "n-id", Name: "latecomer", NetworkMode: "container:p-id"})
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
}

// ndSecond adds a second dependent "sidecar2" (e-id) after "sidecar".
func ndSecond(fd *fakeDocker) {
	const img = "example.com/sidecar2:1"
	e := sampleInspect("e-id", "sidecar2", img)
	e.HostConfig = json.RawMessage(`{"NetworkMode":"container:p-id"}`)
	fd.containers["e-id"] = e
	fd.listed = append(fd.listed, docker.Container{ID: "e-id", Name: "sidecar2", NetworkMode: "container:p-id"})
	fd.imageIDs[img] = e.Image
}

func TestNetDeps_LaterDependentFailureUndoesEarlierOnes(t *testing.T) {
	u, fd := ndFixture(true)
	ndSecond(fd)
	fd.healthByID = map[string]docker.HealthStatus{"new-sidecar2": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack || !strings.Contains(res.Err.Error(), "sidecar2") {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	for _, w := range []string{"remove:new-sidecar", "remove:new-sidecar2", "rename:d-id->sidecar", "rename:e-id->sidecar2"} {
		if opIndex(fd.ops, w) < 0 {
			t.Errorf("missing %s in %v", w, fd.ops)
		}
	}
	if fd.containers["d-id"].Name != "/sidecar" || fd.containers["e-id"].Name != "/sidecar2" {
		t.Errorf("names not restored: %s %s", fd.containers["d-id"].Name, fd.containers["e-id"].Name)
	}
	// both old dependents restarted on the restored parent
	for _, id := range []string{"d-id", "e-id"} {
		if lastOpIndex(fd.ops, "start:"+id) < lastOpIndex(fd.ops, "start:p-id") {
			t.Errorf("%s not restarted after the parent: %v", id, fd.ops)
		}
	}
}

// U10i: from the stop on, the update runs on a context the caller cannot
// cancel, so a cancel during the re-point no longer undoes a healthy update:
// it finishes, and the dependent stays on the new parent.
func TestNetDeps_CancelledContextDuringRepointStillFinishes(t *testing.T) {
	u, fd := ndFixture(true)
	ctx, cancel := context.WithCancel(context.Background())
	fd.hook = func(op string) {
		if op == "start:new-sidecar" {
			cancel()
		}
	}
	res := u.ApplyWithOptions(ctx, "p-id", ndTarget, ApplyOptions{})
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if contains(fd.removed, "new-sidecar") || !contains(fd.removed, "d-id") {
		t.Errorf("want the new dependent kept and the old one removed: %v", fd.ops)
	}
}

func TestNetDeps_SuccessCleanupSurvivesCancelledContext(t *testing.T) {
	u, fd := ndFixture(false)
	ctx, cancel := context.WithCancel(context.Background())
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 3 { // the re-list before removing the old parent
			cancel()
		}
	}
	res := u.ApplyWithOptions(ctx, "p-id", ndTarget, ApplyOptions{})
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v", res.Outcome, res.Err)
	}
	if !contains(fd.removed, "d-id") {
		t.Errorf("preserved old dependent not removed on the recovery context: %v", fd.ops)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestNetDeps_DependentHonoursOwnHealthTimeout(t *testing.T) {
	u, fd := ndFixture(true)
	u.HealthTimeout = 40 * time.Millisecond
	fd.healthUntil = map[string]time.Time{"new-sidecar": time.Now().Add(300 * time.Millisecond)}
	// without a label of its own the dependent is rolled back at the daemon default
	if res := ndApply(u); res.Outcome != OutcomeRolledBack {
		t.Fatalf("default timeout: outcome %s err %v", res.Outcome, res.Err)
	}
	u, fd = ndFixture(true)
	u.HealthTimeout = 40 * time.Millisecond
	fd.healthUntil = map[string]time.Time{"new-sidecar": time.Now().Add(300 * time.Millisecond)}
	fd.containers["d-id"].Config = json.RawMessage(`{"Image":"` + ndDepImg + `","Labels":{"bulwark.health.timeout":"20s"}}`)
	if res := ndApply(u); res.Outcome != OutcomeApplied {
		t.Fatalf("labelled timeout: outcome %s err %v", res.Outcome, res.Err)
	}
}

func TestCheckDependents_ReadOnly(t *testing.T) {
	u, fd := ndFixture(true)
	if err := u.CheckDependents(context.Background(), "p-id"); err != nil {
		t.Fatalf("clean parent: %v", err)
	}
	fd.listed = append(fd.listed, docker.Container{ID: "o-id", Name: "sidecar-bulwark-old", NetworkMode: "bridge"})
	if err := u.CheckDependents(context.Background(), "p-id"); !errors.Is(err, ErrDependentsUnverifiable) {
		t.Fatalf("collision not reported: %v", err)
	}
	for _, o := range fd.ops {
		if strings.HasPrefix(o, "stop:") || strings.HasPrefix(o, "pull:") || strings.HasPrefix(o, "create:") {
			t.Errorf("CheckDependents mutated: %v", fd.ops)
		}
	}
}

// A dependent that was stopped at the pre-flight but started during the pull
// must be restarted when the parent then rolls back early (no repoint ran).
func TestNetDeps_StartedDuringPullRestartedOnEarlyRollback(t *testing.T) {
	u, fd := ndFixture(false)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	fd.hook = func(op string) {
		if op == "list" && fd.listCalls == 2 {
			fd.containers["d-id"].Running = true
		}
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if lastOpIndex(fd.ops, "start:d-id") < lastOpIndex(fd.ops, "start:p-id") {
		t.Errorf("running dependent left on the dead network: %v", fd.ops)
	}
}

// A dependent that was already stopped before the parent stop stays stopped
// through an early rollback.
func TestNetDeps_StoppedBeforeParentStopNotStartedOnEarlyRollback(t *testing.T) {
	u, fd := ndFixture(false)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "start:d-id") >= 0 || opIndex(fd.ops, "stop:d-id") >= 0 {
		t.Errorf("a dependent that was stopped was touched: %v", fd.ops)
	}
}

// A dependent whose process exits when its network dies is observed stopped
// after the parent stop; it was running before, so it is started again.
func ndDiesWithNetwork(fd *fakeDocker) {
	fd.hook = func(op string) {
		if op == "stop:p-id" {
			fd.containers["d-id"].Running = false
		}
	}
}

func TestNetDeps_ExitedOnNetworkLossStartedOnApplied(t *testing.T) {
	u, fd := ndFixture(true)
	ndDiesWithNetwork(fd)
	res := ndApply(u)
	if res.Outcome != OutcomeApplied || len(res.Dependents) != 1 || !res.Dependents[0].Restarted {
		t.Fatalf("outcome %s deps %+v err %v\nops %v", res.Outcome, res.Dependents, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "start:new-sidecar") < 0 {
		t.Errorf("dependent not started on the new parent: %v", fd.ops)
	}
}

func TestNetDeps_ExitedOnNetworkLossStartedOnEarlyRollback(t *testing.T) {
	u, fd := ndFixture(true)
	ndDiesWithNetwork(fd)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if lastOpIndex(fd.ops, "start:d-id") < lastOpIndex(fd.ops, "start:p-id") {
		t.Errorf("dependent left stopped after the rollback: %v", fd.ops)
	}
}

func TestNetDeps_ExitedOnNetworkLossStartedOnRepointRollback(t *testing.T) {
	u, fd := ndFixture(true)
	ndDiesWithNetwork(fd)
	fd.healthByID = map[string]docker.HealthStatus{"new-sidecar": docker.HealthUnhealthy}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack || !res.RolledBack {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if lastOpIndex(fd.ops, "start:d-id") < lastOpIndex(fd.ops, "start:p-id") {
		t.Errorf("dependent left stopped after the rollback: %v", fd.ops)
	}
}

// A container that joined the NEW parent during its health wait is orphaned
// when the rollback removes it: rollback_failed, naming it, never touched.
func TestNetDeps_JoinerOfNewParentFailsRollback(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	base := append([]docker.Container(nil), fd.listed...)
	fd.listFn = func(int) []docker.Container {
		return append(append([]docker.Container(nil), base...), docker.Container{ID: "j-id", Name: "joiner", NetworkMode: "container:new-app", State: "running"})
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !errors.Is(res.Err, ErrRollbackFailed) || !strings.Contains(res.Err.Error(), "joiner") {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
	if opIndex(fd.ops, "stop:j-id") >= 0 || opIndex(fd.ops, "remove:j-id") >= 0 {
		t.Errorf("stray joiner was touched: %v", fd.ops)
	}
}

// An untouched dependent that cannot be inspected at rollback time is not
// confirmed restored: rollback_failed, never a clean rollback.
func TestNetDeps_UntouchedDependentUninspectableIsRollbackFailed(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-app": docker.HealthUnhealthy}
	// gone after the parent stop (the pre-stop re-check would hold it earlier)
	fd.hook = func(op string) {
		if op == "start:new-app" {
			delete(fd.containers, "d-id")
		}
	}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack || !errors.Is(res.Err, ErrRollbackFailed) {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

// The image is checked again right before the create: a tag that moves
// between repointOne's first check and the create must not move the dependent.
func TestNetDeps_ImageMovedBeforeCreateAborts(t *testing.T) {
	u, fd := ndFixture(true)
	calls := 0
	fd.imageHook = func(ref string) {
		if ref != ndDepImg {
			return
		}
		calls++
		// 1: pre-flight, 2: repointOne's first check, 3: right before create
		if calls == 3 {
			fd.imageIDs[ndDepImg] = "sha256:moved"
		}
	}
	res := ndApply(u)
	if calls < 3 {
		t.Fatalf("only %d dependent image checks ran", calls)
	}
	if res.Outcome != OutcomeRolledBack || !res.RolledBack || !strings.Contains(res.Err.Error(), "different image") {
		t.Fatalf("outcome %s err %v\nops %v", res.Outcome, res.Err, fd.ops)
	}
	if opIndex(fd.ops, "create:sidecar") >= 0 {
		t.Errorf("dependent created on a moved image: %v", fd.ops)
	}
}

// A dependent whose undo failed must neither be stopped again nor started.
func TestNetDeps_UndoBadDependentNeverRestarted(t *testing.T) {
	u, fd := ndFixture(true)
	fd.healthByID = map[string]docker.HealthStatus{"new-sidecar": docker.HealthUnhealthy}
	fd.failurePoints = map[string]error{"remove:new-sidecar": errors.New("busy")}
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
	n := 0
	for _, o := range fd.ops {
		if o == "stop:d-id" {
			n++
		}
	}
	if n != 1 || opIndex(fd.ops, "start:d-id") >= 0 {
		t.Errorf("half-undone dependent was stopped again (%d stops) or started: %v", n, fd.ops)
	}
}

func TestNetDeps_OwnContainerHoldIsDistinct(t *testing.T) {
	u, _ := ndHexFixture()
	u.procRoot = ndProcRoot(t, ndHexID)
	res := u.ApplyWithOptions(context.Background(), ndHexID, ndTarget, ApplyOptions{})
	if !res.DependentsBlocked || !errors.Is(res.Err, ErrOwnNetnsParent) || !errors.Is(res.Err, ErrDependentsUnverifiable) {
		t.Fatalf("blocked=%v err=%v", res.DependentsBlocked, res.Err)
	}
	// an ordinary unverifiable dependent set is not the own-container case
	u2, fd2 := ndFixture(true)
	fd2.listed = append(fd2.listed, docker.Container{ID: "o-id", Name: "sidecar-bulwark-old", NetworkMode: "bridge"})
	res = ndApply(u2)
	if !res.DependentsBlocked || errors.Is(res.Err, ErrOwnNetnsParent) {
		t.Fatalf("blocked=%v err=%v", res.DependentsBlocked, res.Err)
	}
}

// A failed removal of the preserved old dependent is surfaced to the operator.
func TestNetDeps_LeftoverOldDependentWarns(t *testing.T) {
	u, fd := ndFixture(false)
	fd.failurePoints = map[string]error{"remove:d-id": errors.New("busy")}
	res := ndApply(u)
	if res.Outcome != OutcomeApplied || len(res.Dependents) != 1 || !res.Dependents[0].OldNotRemoved {
		t.Fatalf("outcome %s deps %+v err %v", res.Outcome, res.Dependents, res.Err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "sidecar-bulwark-old") || !strings.Contains(res.Warnings[0], "by hand") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	u2, _ := ndFixture(false)
	if res := ndApply(u2); len(res.Warnings) != 0 {
		t.Errorf("clean update warned: %v", res.Warnings)
	}
}

// A dependent bulwark itself started and verified (updated earlier in the
// same cycle) does not wait out the window again, unless it restarted since.
func TestNetDeps_VerifiedDependentSkipsWindowUnlessRestarted(t *testing.T) {
	cases := map[string]struct {
		startedAgo time.Duration
		restarts   int
		wantHold   bool
	}{
		"verified, not restarted":         {startedAgo: 20 * time.Second, wantHold: false},
		"restarted after verification":    {startedAgo: 5 * time.Second, wantHold: true},
		"policy restart since (count up)": {startedAgo: 20 * time.Second, restarts: 1, wantHold: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			u, fd := ndFixture(true)
			id := "verified-" + strings.ReplaceAll(name, " ", "-")
			d := fd.containers["d-id"]
			delete(fd.containers, "d-id")
			d.ID = id
			fd.containers[id] = d
			fd.listed[1].ID = id
			t.Cleanup(resetVerified)
			now := time.Now()
			u.markVerified(id, now.Add(-20*time.Second)) // the start it was verified in
			d.StartedAt = now.Add(-tc.startedAgo)
			d.RestartCount = tc.restarts
			res := ndApply(u)
			if res.DependentsBlocked != tc.wantHold {
				t.Fatalf("blocked=%v want %v: outcome %s err %v", res.DependentsBlocked, tc.wantHold, res.Outcome, res.Err)
			}
		})
	}
}

// A failed dependent create that made nothing must not take an unrelated
// container found by Docker's ID-prefix fallback for the stray.
func TestNetDeps_CreateFailedIDPrefixMatchIsNotRemoved(t *testing.T) {
	u, fd := ndFixture(true)
	other := sampleInspect("sidecar0123456789", "other", "docker.io/library/redis:7")
	fd.containers["sidecar0123456789"] = other
	fd.failurePoints = map[string]error{"create:sidecar": errors.New("timeout")}
	ndApply(u)
	if opIndex(fd.ops, "remove:sidecar0123456789") >= 0 {
		t.Errorf("unrelated container matched by ID prefix removed: %v", fd.ops)
	}
}
