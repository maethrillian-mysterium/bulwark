package updater

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/docker"
)

const (
	ndParentImg = "example.com/app:1"
	ndTarget    = "example.com/app:2"
	ndDepImg    = "example.com/sidecar:1"
)

// ndFixture is a parent "app" (p-id) with one dependent "sidecar" (d-id)
// that joins its network namespace.
func ndFixture(depRunning bool) (*Updater, *fakeDocker) {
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
	fd.failurePoints = map[string]error{"stop:p-id": errors.New("stop boom"), "start:d-id": errors.New("no netns")}
	u.stopSettle = time.Millisecond
	res := ndApply(u)
	if res.Outcome != OutcomeRollbackFailed || res.RolledBack {
		t.Fatalf("outcome %s rolledBack %v err %v", res.Outcome, res.RolledBack, res.Err)
	}
}

func TestNetDeps_StopFailedRestoredRestartsDependents(t *testing.T) {
	u, fd := ndFixture(true)
	fd.failurePoints = map[string]error{"stop:p-id": errors.New("stop boom")}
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
		"dependent inspect error": func(fd *fakeDocker) {
			delete(fd.containers, "d-id")
		},
		"image moved": func(fd *fakeDocker) { fd.imageIDs[ndDepImg] = "sha256:other" },
		"image gone":  func(fd *fakeDocker) { delete(fd.imageIDs, ndDepImg) },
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
