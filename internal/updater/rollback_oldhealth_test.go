package updater

import (
	"context"
	"errors"
	"testing"

	"github.com/ranklancer/bulwark/internal/docker"
)

// A rollback whose restarted old container then goes unhealthy is not a clean
// rollback: rollback_failed, the old container is left as it is (not stopped
// again), and the snapshot is kept.
func TestRollback_OldContainerUnhealthyAfterRestart_IsRollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	d.hook = func(op string) {
		if op == "start:old-id" {
			d.healthByID = map[string]docker.HealthStatus{"old-id": docker.HealthUnhealthy}
		}
	}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if len(snap.destroyed) != 0 {
		t.Errorf("snapshot destroyed after a failed rollback: %v", snap.destroyed)
	}
	if n := countOps(d.ops, "stop:old-id"); n != 1 {
		t.Errorf("old container stopped %d times; only the update's own stop is allowed", n)
	}
}

// Same when no data was touched (the new container never started): the old
// container's snapshot is not destroyed while the old container is unhealthy.
func TestRollback_OldContainerCrashLoopAfterRestart_KeepsUnusedSnapshot(t *testing.T) {
	d := newOutcomeDocker()
	d.failurePoints["start:new-app"] = errors.New("boom")
	d.hook = func(op string) {
		if op == "start:old-id" {
			d.healthByID = map[string]docker.HealthStatus{"old-id": docker.HealthUnhealthy}
		}
	}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if len(snap.destroyed) != 0 {
		t.Errorf("unused snapshot destroyed while the old container is unhealthy: %v", snap.destroyed)
	}
}

// A failure to stop/rename the old container restarts it; if it is then
// unhealthy the outcome is rollback_failed, not stop_failed_restored.
func TestRecoverBeforeCreate_OldUnhealthyAfterRestart_IsRollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["rename"] = 1
	d.hook = func(op string) {
		if op == "start:old-id" {
			d.healthByID = map[string]docker.HealthStatus{"old-id": docker.HealthUnhealthy}
		}
	}
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRollbackFailed)
}

// A create whose ack was lost leaves an unstarted container holding the name;
// the rollback finds it by name and removes it, so the old container takes
// its name back and the rollback is clean.
func TestCreateLostAck_StrayRemovedAndNameRestored(t *testing.T) {
	d := newOutcomeDocker()
	d.lostAck = map[string]bool{"create:app": true}
	d.failurePoints["create"] = errors.New("ack lost")
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRolledBack)
	if !containsOp(d.ops, "remove:new-app") {
		t.Errorf("stray created container not removed: %v", d.ops)
	}
	if d.old().NameWithoutSlash() != "app" || !d.old().Running {
		t.Errorf("old container not back: name=%q running=%v", d.old().NameWithoutSlash(), d.old().Running)
	}
}

func countOps(ops []string, op string) int {
	n := 0
	for _, o := range ops {
		if o == op {
			n++
		}
	}
	return n
}
