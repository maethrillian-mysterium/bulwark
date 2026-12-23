package updater

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// crashState builds the Docker state a crash leaves behind: the old
// container stopped under its preserved name with policy "no" (as the
// update left it), and optionally the new container under the original
// name.
func crashState(t *testing.T, newRunning *bool) *policyDocker {
	t.Helper()
	d := newPolicyDocker("no")
	old := d.old()
	old.Name = "/app" + PreservedSuffix
	old.Running = false
	if newRunning != nil {
		d.containers["new-app"] = &docker.ContainerInspect{
			ID: "new-app", Name: "/app", ImageRef: "ghcr.io/owner/app:2.0", Running: *newRunning,
			Config: json.RawMessage(`{"Image":"ghcr.io/owner/app:2.0"}`),
		}
	}
	return d
}

func journalWith(e JournalEntry) *recordingJournal {
	j := newRecordingJournal()
	if e.Container == "" {
		e.Container = "app"
	}
	if e.OldID == "" {
		e.OldID = "old-id"
	}
	if e.RestartPolicy.Name == "" {
		e.RestartPolicy = docker.RestartPolicy{Name: "always"}
	}
	j.entries[e.OldID] = e
	return j
}

func recoverOne(t *testing.T, u *Updater, d *policyDocker) Recovery {
	t.Helper()
	got, err := u.Recover(context.Background(), d)
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 recovery, got %+v", got)
	}
	return got[0]
}

func boolp(b bool) *bool { return &b }

func assertOldBack(t *testing.T, d *policyDocker, policy string) {
	t.Helper()
	if d.old().NameWithoutSlash() != "app" || !d.old().Running {
		t.Fatalf("old container not back: name %s running %v\nops: %v", d.old().Name, d.old().Running, d.ops)
	}
	if got := d.old().RestartPolicy().Name; got != policy {
		t.Errorf("restart policy = %q, want %q", got, policy)
	}
}

func TestRecover_StoppingPhase_OldRestartedSnapshotDestroyed(t *testing.T) {
	d := crashState(t, nil)
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseStopping, SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack || r.Err != nil {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	assertOldBack(t, d, "always")
	if len(snap.restored) != 0 || len(snap.destroyed) != 1 {
		t.Errorf("nothing ran on the data, so destroy, not restore: restored=%v destroyed=%v", snap.restored, snap.destroyed)
	}
	if len(u.Journal.(*recordingJournal).entries) != 0 {
		t.Error("journal entry not cleared")
	}
}

func TestRecover_RecreatingPhase_NeverStartedNewRemovedNoRestore(t *testing.T) {
	d := crashState(t, boolp(false))
	d.created = map[string]bool{"new-app": true}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseRecreating, NewID: "new-app", SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if !containsOp(d.ops, "remove:new-app") {
		t.Errorf("new container not removed: %v", d.ops)
	}
	if len(snap.restored) != 0 || len(snap.destroyed) != 1 {
		t.Errorf("restored=%v destroyed=%v; want no restore, one destroy", snap.restored, snap.destroyed)
	}
	assertOldBack(t, d, "always")
}

func TestRecover_StartedPhase_FullRollbackWithRestore(t *testing.T) {
	d := crashState(t, boolp(true))
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if len(snap.restored) != 1 {
		t.Fatalf("the new container ran, so the snapshot must be restored: %v", snap.restored)
	}
	remove, oldStart := indexOf(d.ops, "remove:new-app"), indexOf(d.ops, "start:old-id")
	if remove < 0 || oldStart < remove {
		t.Fatalf("new must be removed before old starts: %v", d.ops)
	}
	assertOldBack(t, d, "always")
}

func TestRecover_StartedPhase_RestoreFails_OldStaysStoppedPolicyNo(t *testing.T) {
	d := crashState(t, boolp(true))
	u := fastUpdater(d)
	u.Snapshots = &fakeSnapshotBackend{failOnRestore: true}
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryFailed || r.Err == nil {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if d.old().Running {
		t.Fatal("old container started on unrestored data")
	}
	if got := d.old().RestartPolicy().Name; got != "no" {
		t.Fatalf("policy = %q, want no", got)
	}
}

func TestRecover_HealthyPhase_NewRunning_Completed(t *testing.T) {
	d := crashState(t, boolp(true))
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseHealthy, NewID: "new-app", SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryCompleted || r.Err != nil {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if !containsOp(d.ops, "remove:old-id") || containsOp(d.ops, "remove:new-app") {
		t.Fatalf("want old removed and new kept: %v", d.ops)
	}
	if len(snap.destroyed) != 1 || len(snap.restored) != 0 {
		t.Errorf("restored=%v destroyed=%v", snap.restored, snap.destroyed)
	}
}

// A new container that passed health but is not running at recovery (a
// reboot before the daemon restarted it, or a crash later) is neither
// rolled back onto nor cleaned up: the fallback is kept for a human.
func TestRecover_HealthyPhase_NewNotRunning_FallbackKept(t *testing.T) {
	d := crashState(t, boolp(false))
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseHealthy, NewID: "new-app", SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || !strings.Contains(r.Err.Error(), `"always"`) {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if len(snap.restored)+len(snap.destroyed) != 0 || containsOp(d.ops, "remove:old-id") || containsOp(d.ops, "remove:new-app") {
		t.Fatalf("fallback touched: snaps %v %v ops %v", snap.restored, snap.destroyed, d.ops)
	}
}

// Crash after the old container was removed: the update is complete.
func TestRecover_HealthyPhase_OldAlreadyGone_Completed(t *testing.T) {
	d := crashState(t, boolp(true))
	delete(d.containers, "old-id")
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseHealthy, NewID: "new-app", SnapshotID: "tank/app@s"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryCompleted || len(snap.destroyed) != 1 {
		t.Fatalf("action %s err %v destroyed %v", r.Action, r.Err, snap.destroyed)
	}
}

// The old container is running again (the policy clear failed and the
// daemon restarted it, or an operator started it): restoring the snapshot
// under it is not safe.
func TestRecover_StartedPhase_OldRunning_NeedsHumanNoRestore(t *testing.T) {
	d := crashState(t, boolp(true))
	d.old().Running = true
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || len(snap.restored) != 0 || containsOp(d.ops, "remove:new-app") {
		t.Fatalf("action %s restored %v ops %v", r.Action, snap.restored, d.ops)
	}
}

// A "recreating" record whose new container is running anyway is treated
// as having run: the snapshot is restored, not destroyed.
func TestRecover_RecreatingPhase_NewRunningAnyway_Restores(t *testing.T) {
	d := crashState(t, boolp(true))
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseRecreating, NewID: "new-app", SnapshotID: "tank/app@s"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack || len(snap.restored) != 1 || len(snap.destroyed) != 0 {
		t.Fatalf("action %s restored %v destroyed %v", r.Action, snap.restored, snap.destroyed)
	}
}

// Somebody recreated the service by hand while bulwark was down: never
// remove their container or start the old one beside it.
func TestRecover_ForeignContainerHoldsName_NeedsHumanNothingTouched(t *testing.T) {
	d := crashState(t, nil)
	d.containers["hand-made"] = &docker.ContainerInspect{ID: "hand-made", Name: "/app", Running: true}
	u := fastUpdater(d)
	u.Snapshots = &fakeSnapshotBackend{}
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"})

	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	for _, op := range d.ops {
		if !strings.HasPrefix(op, "inspect:") {
			t.Fatalf("recovery changed something: %v", d.ops)
		}
	}
}

// --- leftovers with no journal entry ---------------------------------------------

// A leftover with no journal entry is never started, even with no
// snapshot backend: nothing proves its data is the data it ran on.
func TestRecover_Leftover_NoRecord_NeverStarted(t *testing.T) {
	d := crashState(t, nil)
	u := fastUpdater(d)
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || r.Journaled {
		t.Fatalf("action %s journaled %v err %v", r.Action, r.Journaled, r.Err)
	}
	if d.old().Running || d.old().NameWithoutSlash() != "app"+PreservedSuffix {
		t.Fatalf("leftover touched: %v", d.ops)
	}
}

// Review round 4: a needs-human result must stay needs-human on the next
// start, after its journal entry is gone.
func TestRecover_NeedsHumanStaysNeedsHumanOnNextStart(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	u := fastUpdater(d)
	u.Journal = newRecordingJournal()
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
	delete(d.containers, res.NewContainerID)
	for i := 0; i < 2; i++ {
		r := recoverOne(t, u, d)
		if r.Action != RecoveryNeedsHuman {
			t.Fatalf("run %d: action %s", i+1, r.Action)
		}
	}
	if d.old().Running {
		t.Fatalf("old image started on a later run: %v", d.ops)
	}
}

func TestRecover_Leftover_SnapshotsConfigured_NeedsHumanPolicyCleared(t *testing.T) {
	d := crashState(t, nil)
	setPolicy(d.old(), docker.RestartPolicy{Name: "always"})
	u := fastUpdater(d)
	u.Snapshots = &fakeSnapshotBackend{}
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if d.old().Running || d.old().NameWithoutSlash() != "app"+PreservedSuffix {
		t.Fatalf("leftover touched: %v", d.ops)
	}
	if got := d.old().RestartPolicy().Name; got != "no" {
		t.Fatalf("policy = %q, want no", got)
	}
	if !strings.Contains(r.Err.Error(), `"always"`) {
		t.Errorf("report must name the original policy: %v", r.Err)
	}
}

func TestRecover_Leftover_NewHoldsName_NeedsHuman(t *testing.T) {
	d := crashState(t, boolp(true))
	u := fastUpdater(d)
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || d.old().Running {
		t.Fatalf("action %s, old running %v", r.Action, d.old().Running)
	}
}

func TestRecover_Leftover_RunningUnderPreservedName_NeedsHuman(t *testing.T) {
	d := crashState(t, nil)
	d.old().Running = true
	u := fastUpdater(d)
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman {
		t.Fatalf("action %s", r.Action)
	}
	for _, op := range d.ops {
		if !strings.HasPrefix(op, "inspect:") {
			t.Fatalf("recovery changed something: %v", d.ops)
		}
	}
}

func TestRecover_NothingToDo(t *testing.T) {
	d := newPolicyDocker("always")
	u := fastUpdater(d)
	u.Journal = newRecordingJournal()
	got, err := u.Recover(context.Background(), d)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v err %v", got, err)
	}
	if len(d.ops) != 0 {
		t.Fatalf("recovery touched a healthy host: %v", d.ops)
	}
}

// Recovery holds the apply lock: it never acts on an update in flight.
func TestRecover_WaitsForTheApplyLock(t *testing.T) {
	applySem <- struct{}{}
	defer func() { <-applySem }()
	d := crashState(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := fastUpdater(d).Recover(ctx, d); err == nil {
		t.Fatal("Recover ran while an update held the lock")
	}
	if len(d.ops) != 0 {
		t.Fatalf("touched: %v", d.ops)
	}
}

// A "recreating" record whose new container ran and exited (a hand start)
// still counts as having run.
func TestRecover_RecreatingPhase_NewRanAndExited_Restores(t *testing.T) {
	d := crashState(t, boolp(false)) // exited, not "created"
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseRecreating, NewID: "new-app", SnapshotID: "tank/app@s"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack || len(snap.restored) != 1 {
		t.Fatalf("action %s restored %v", r.Action, snap.restored)
	}
}

// The crash came while the daemon was still stopping the old container:
// recovery waits for the stop to finish before restarting it.
func TestRecover_StoppingPhase_WaitsForDaemonStop(t *testing.T) {
	d := crashState(t, nil)
	d.old().Name = "/app"
	d.old().Running = true
	sd := &settlingPolicy{policyDocker: d, stopsAfter: 3}
	u := fastUpdater(sd)
	u.stopSettle = 2 * time.Second
	u.Journal = journalWith(JournalEntry{Phase: PhaseStopping})
	got, err := u.Recover(context.Background(), sd)
	if err != nil || len(got) != 1 || got[0].Action != RecoveryRolledBack {
		t.Fatalf("got %+v err %v", got, err)
	}
	if sd.inspects < 3 {
		t.Fatalf("recovery did not wait for the daemon's stop (inspects %d)", sd.inspects)
	}
	if !d.old().Running {
		t.Fatal("old container not running after recovery")
	}
}

// settlingPolicy reports the old container running for the first few
// inspects, then stopped, as a daemon finishing a stop would.
type settlingPolicy struct {
	*policyDocker
	stopsAfter int
	inspects   int
}

func (s *settlingPolicy) InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error) {
	if id == "old-id" {
		s.inspects++
		if s.inspects == s.stopsAfter {
			s.old().Running = false
		}
	}
	return s.policyDocker.InspectContainer(ctx, id)
}

// An update whose old container could not be removed stays on record as
// finished, so recovery completes it instead of restoring the old image.
func TestJournal_KeptWhenOldRemoveFails(t *testing.T) {
	d := newPolicyDocker("")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := newRecordingJournal()
	u := fastUpdater(d)
	u.Journal = j
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
	e, ok := j.entries["old-id"]
	if !ok || e.Phase != PhaseHealthy || e.NewID == "" {
		t.Fatalf("journal entry = %+v (kept %v), want phase healthy with the new ID", e, ok)
	}
}

// Recovery repeats the shared-dataset check before restoring an
// auto-inferred target, as an in-process rollback does; a refusal leaves
// the old container stopped with policy "no".
func TestRecover_InferredTargetRecheckedBeforeRestore(t *testing.T) {
	d := crashState(t, boolp(true))
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap // no MountTable: the re-check cannot confirm the target
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s", SnapshotTarget: "tank/app", SnapshotInferred: true})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryFailed || len(snap.restored) != 0 {
		t.Fatalf("action %s restored %v err %v", r.Action, snap.restored, r.Err)
	}
	if d.old().Running || d.old().RestartPolicy().Name != "no" {
		t.Fatalf("old running %v policy %q", d.old().Running, d.old().RestartPolicy().Name)
	}
}

// Review round 3 (H1): an update that passed health, whose old container
// could not be removed (entry kept, snapshot already destroyed), and whose
// new container is then removed by hand, must not bring the old image back
// on data the new one may have migrated.
func TestRecover_KeptHealthyEntry_NewGone_OldStaysStopped(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := newRecordingJournal()
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeApplied)
	if len(snap.destroyed) != 1 {
		t.Fatalf("snapshot not destroyed after a good update: %v", snap.destroyed)
	}
	delete(d.containers, res.NewContainerID) // the operator removed the new container

	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if d.old().Running || d.old().NameWithoutSlash() != "app"+PreservedSuffix {
		t.Fatalf("old image brought back on migrated data: %v", d.ops)
	}
}

// The same kept entry with the new container still running is completed.
func TestRecover_KeptHealthyEntry_NewRunning_Completed(t *testing.T) {
	d := newPolicyDocker("")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := newRecordingJournal()
	u := fastUpdater(d)
	u.Journal = j
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
	d.containers[res.NewContainerID].Running = true
	r := recoverOne(t, u, d)
	if r.Action != RecoveryCompleted || !containsOp(d.ops, "remove:old-id") {
		t.Fatalf("action %s err %v ops %v", r.Action, r.Err, d.ops)
	}
}

// Review round 5 (M1): with no snapshot backend, a failed "healthy" write
// plus a failed old-container removal and a failed journal delete leave a
// stale "started" entry behind a healthy update. Recovery must not remove
// the running new container and start the old image on unrestored data.
func TestRecover_StaleStartedEntry_NoSnapshot_NewKeptRunning(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := &failOnPhase{recordingJournal: newRecordingJournal(), phase: PhaseHealthy}
	j.failDel = true
	u := fastUpdater(d)
	u.Journal = j
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
	if e := j.entries["old-id"]; e.Phase != PhaseStarted {
		t.Fatalf("setup: want a stale started entry, got %+v", e)
	}
	d.containers[res.NewContainerID].Running = true
	d.ops = nil

	got, err := u.Recover(context.Background(), d)
	if err != nil || len(got) != 1 {
		t.Fatalf("Recover: %v %+v", err, got)
	}
	r := got[0]
	if r.Action != RecoveryNeedsHuman {
		t.Fatalf("action %s err %v ops %v", r.Action, r.Err, d.ops)
	}
	for _, op := range d.ops {
		if strings.HasPrefix(op, "stop:") || strings.HasPrefix(op, "remove:") || strings.HasPrefix(op, "start:") || strings.HasPrefix(op, "rename:") {
			t.Fatalf("recovery changed containers: %v", d.ops)
		}
	}
	if !strings.Contains(r.Note, "journal entry could not be cleared") {
		t.Errorf("note = %q, want the failed delete reported", r.Note)
	}
}

// A snapshot recorded but no backend configured now is the same case: there
// is nothing that can restore the data.
func TestRecover_StartedPhase_NewRunning_NoBackend_NeedsHuman(t *testing.T) {
	d := crashState(t, boolp(true))
	u := fastUpdater(d)
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || containsOp(d.ops, "remove:new-app") || d.old().Running {
		t.Fatalf("action %s err %v ops %v", r.Action, r.Err, d.ops)
	}
}

// A new container that is not running (crashed, or killed with bulwark)
// is no service to keep: without a snapshot the old one comes back, as an
// in-process health rollback would do.
func TestRecover_StartedPhase_NewStopped_NoSnapshot_RollsBack(t *testing.T) {
	d := crashState(t, boolp(false))
	u := fastUpdater(d)
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack {
		t.Fatalf("action %s err %v ops %v", r.Action, r.Err, d.ops)
	}
	assertOldBack(t, d, "always")
}

// Review round 5 (L3): a healthy entry whose old container was started
// again by hand is left alone, not force-removed.
func TestRecover_HealthyPhase_OldRunning_NotRemoved(t *testing.T) {
	d := crashState(t, boolp(true))
	d.old().Running = true
	u := fastUpdater(d)
	u.Journal = journalWith(JournalEntry{Phase: PhaseHealthy, NewID: "new-app"})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || containsOp(d.ops, "remove:old-id") {
		t.Fatalf("action %s err %v ops %v", r.Action, r.Err, d.ops)
	}
}

// Review round 5 (L1): a recovery that worked stays reported as worked
// when only its journal entry cannot be deleted.
func TestRecover_DeleteFailure_KeepsAction(t *testing.T) {
	d := crashState(t, boolp(true))
	u := fastUpdater(d)
	j := journalWith(JournalEntry{Phase: PhaseHealthy, NewID: "new-app"})
	j.failDel = true
	u.Journal = j
	r := recoverOne(t, u, d)
	if r.Action != RecoveryCompleted || r.Err != nil || !strings.Contains(r.Note, "could not be cleared") {
		t.Fatalf("action %s err %v note %q", r.Action, r.Err, r.Note)
	}
}

// Review round 6 (M1): when the "healthy" write and the journal delete both
// fail, the snapshot a stale "started" entry names is kept, so recovery
// restores real data instead of removing the new container and failing on
// a destroyed snapshot.
func TestApply_HealthyWriteAndDeleteFail_SnapshotKeptForRecovery(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := &failOnPhase{recordingJournal: newRecordingJournal(), phase: PhaseHealthy}
	j.failDel = true
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeApplied)
	if len(snap.destroyed) != 0 {
		t.Fatalf("snapshot destroyed while the journal still says started: %v", snap.destroyed)
	}
	if e := j.entries["old-id"]; e.Phase != PhaseStarted || e.SnapshotID == "" {
		t.Fatalf("entry = %+v", e)
	}
}

// When only the "healthy" write fails, the entry is deleted at once: an
// unrecorded leftover is never started, so the snapshot can go.
func TestApply_HealthyWriteFails_EntryClearedSnapshotDestroyed(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := &failOnPhase{recordingJournal: newRecordingJournal(), phase: PhaseHealthy}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeApplied)
	if len(j.entries) != 0 || len(snap.destroyed) != 1 {
		t.Fatalf("entries %+v destroyed %v", j.entries, snap.destroyed)
	}
	d.containers[res.NewContainerID].Running = true
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || r.Journaled || d.old().Running {
		t.Fatalf("leftover: action %s journaled %v ops %v", r.Action, r.Journaled, d.ops)
	}
}

// Review round 7: a healthy update whose journal delete fails leaves a
// "healthy" entry without the snapshot ID it already destroyed, so recovery
// neither reports a phantom snapshot nor rolls anything back.
func TestApply_DeleteFailsAfterHealthy_EntryHealthyWithoutSnapshot(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	j := newRecordingJournal()
	j.failDel = true
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeApplied)
	e := j.entries["old-id"]
	if e.Phase != PhaseHealthy || e.SnapshotID != "" || len(snap.destroyed) != 1 {
		t.Fatalf("entry %+v destroyed %v", e, snap.destroyed)
	}
	d.containers[res.NewContainerID].Running = true
	r := recoverOne(t, u, d)
	if r.Action != RecoveryCompleted || r.Note == "" || strings.Contains(r.Note, "snapshot") {
		t.Fatalf("action %s err %v note %q", r.Action, r.Err, r.Note)
	}
}

// --- shared-network dependents (U09) -------------------------------------

// The journal names the dependents and enters "repointing" before they are
// moved to the new container.
func TestJournal_DependentsAndRepointingPhase(t *testing.T) {
	u, fd := ndFixture(true)
	j := newRecordingJournal()
	var seen JournalEntry
	u.Journal = &spyJournal{recordingJournal: j, onPut: func(e JournalEntry) {
		if e.Phase == PhaseRepointing {
			seen = e
		}
	}}
	res := ndApply(u)
	if res.Outcome != OutcomeApplied {
		t.Fatalf("outcome %s err %v ops %v", res.Outcome, res.Err, fd.ops)
	}
	if got := strings.Join(j.phases, ","); !strings.Contains(got, "started+new,repointing+new,healthy+new") {
		t.Fatalf("phases %s", got)
	}
	if len(seen.Dependents) != 1 || seen.Dependents[0].Name != "sidecar" || seen.Dependents[0].ID != "d-id" || !seen.Dependents[0].WasRunning {
		t.Fatalf("dependents %+v", seen.Dependents)
	}
}

// A failed "repointing" write rolls back before any dependent is touched.
func TestJournal_RepointingWriteFails_RollsBack(t *testing.T) {
	u, fd := ndFixture(true)
	u.Journal = &failOnPhase{recordingJournal: newRecordingJournal(), phase: PhaseRepointing}
	res := ndApply(u)
	if res.Outcome != OutcomeRolledBack {
		t.Fatalf("outcome %s err %v ops %v", res.Outcome, res.Err, fd.ops)
	}
	for _, op := range fd.ops {
		if strings.HasPrefix(op, "create:sidecar") {
			t.Fatalf("dependent recreated after the journal failed: %v", fd.ops)
		}
	}
}

func crashStateWithDependent(t *testing.T, newRunning *bool) *policyDocker {
	d := crashState(t, newRunning)
	d.containers["dep-id"] = &docker.ContainerInspect{ID: "dep-id", Name: "/sidecar", Running: false,
		Config: json.RawMessage(`{"Image":"ghcr.io/owner/side:1.0.0"}`), HostConfig: json.RawMessage(`{"NetworkMode":"container:old-id"}`)}
	return d
}

// After a crash mid re-point both containers and the dependents are left
// for a human, and the report names the dependents.
func TestRecover_RepointingPhase_NeedsHumanNamesDependents(t *testing.T) {
	d := crashStateWithDependent(t, boolp(true))
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseRepointing, NewID: "new-app", SnapshotID: "tank/app@s",
		Dependents: []JournalDependent{{Name: "sidecar", ID: "dep-id", WasRunning: true}}})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryNeedsHuman || !strings.Contains(r.Err.Error(), "sidecar") {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	for _, op := range d.ops {
		if strings.HasPrefix(op, "stop:") || strings.HasPrefix(op, "remove:") || strings.HasPrefix(op, "start:") || strings.HasPrefix(op, "rename:") {
			t.Fatalf("recovery changed containers: %v", d.ops)
		}
	}
	if len(snap.restored)+len(snap.destroyed) != 0 {
		t.Fatalf("snapshot touched: %v %v", snap.restored, snap.destroyed)
	}
}

// A rollback restarts the dependents that were running, after the old
// container is back. Docker keeps a dependent "running" when its parent
// stops (with no network left), so it is stopped and started again; ones
// that were stopped stay stopped.
func TestRecover_RollbackRestartsRunningDependents(t *testing.T) {
	d := crashStateWithDependent(t, boolp(true))
	d.containers["dep-id"].Running = true
	d.containers["idle-id"] = &docker.ContainerInspect{ID: "idle-id", Name: "/idle", Config: json.RawMessage(`{"Image":"x"}`)}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s",
		Dependents: []JournalDependent{{Name: "sidecar", ID: "dep-id", WasRunning: true}, {Name: "idle", ID: "idle-id"}}})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryRolledBack {
		t.Fatalf("action %s err %v ops %v", r.Action, r.Err, d.ops)
	}
	old, stop, dep := indexOf(d.ops, "start:old-id"), indexOf(d.ops, "stop:dep-id"), indexOf(d.ops, "start:dep-id")
	if dep < 0 || dep < old || stop < old || stop > dep {
		t.Fatalf("dependent not stopped and restarted after the old container: %v", d.ops)
	}
	if containsOp(d.ops, "start:idle-id") {
		t.Fatalf("a stopped dependent was started: %v", d.ops)
	}
}

// A dependent that cannot be restarted makes the recovery a failure.
func TestRecover_DependentGone_Failed(t *testing.T) {
	d := crashState(t, nil)
	u := fastUpdater(d)
	u.Journal = journalWith(JournalEntry{Phase: PhaseStopping,
		Dependents: []JournalDependent{{Name: "sidecar", ID: "dep-id", WasRunning: true}}})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryFailed || !strings.Contains(r.Err.Error(), "sidecar") {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	assertOldBack(t, d, "always")
}

type spyJournal struct {
	*recordingJournal
	onPut func(JournalEntry)
}

func (s *spyJournal) Put(e JournalEntry) error {
	s.onPut(e)
	return s.recordingJournal.Put(e)
}

type failSecondHealthy struct {
	*recordingJournal
	n int
}

func (f *failSecondHealthy) Put(e JournalEntry) error {
	if e.Phase == PhaseHealthy {
		f.n++
		if f.n == 2 {
			return errors.New("disk full")
		}
	}
	return f.recordingJournal.Put(e)
}

// Review (merge): when the write that drops the snapshot from a kept
// "healthy" entry fails, the snapshot is left to that entry (recovery of the
// healthy update destroys it) instead of also being handed to retention.
func TestApply_ClearSnapshotWriteFails_SnapshotLeftToEntry(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	d.failNth["remove"] = 1
	j := &failSecondHealthy{recordingJournal: newRecordingJournal()}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeApplied)
	e := j.entries["old-id"]
	if e.Phase != PhaseHealthy || e.SnapshotID == "" || len(snap.destroyed) != 0 || res.SnapshotRetained {
		t.Fatalf("entry %+v destroyed %v retained %v", e, snap.destroyed, res.SnapshotRetained)
	}
}

// A rollback that fails still tells the operator the dependents need a
// restart once the old container runs.
func TestRecover_FailedRollbackNamesDependents(t *testing.T) {
	d := crashStateWithDependent(t, boolp(true))
	d.containers["dep-id"].Running = true
	u := fastUpdater(d)
	u.Snapshots = &fakeSnapshotBackend{failOnRestore: true}
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, NewID: "new-app", SnapshotID: "tank/app@s",
		Dependents: []JournalDependent{{Name: "sidecar", ID: "dep-id", WasRunning: true}}})
	r := recoverOne(t, u, d)
	if r.Action != RecoveryFailed || !strings.Contains(r.Err.Error(), "sidecar") || !strings.Contains(r.Err.Error(), "restarted") {
		t.Fatalf("action %s err %v", r.Action, r.Err)
	}
	if containsOp(d.ops, "start:dep-id") {
		t.Fatalf("dependent restarted while the old container is down: %v", d.ops)
	}
}

// Startup recovery waits for the restarted old container with the journaled
// bulwark.health.timeout, not the daemon default. The daemon-wide timeout here
// is 20ms; the entry's is 1s, so a container that never turns healthy must be
// waited on for about a second.
func TestRecover_StartedPhase_HonoursJournaledHealthTimeout(t *testing.T) {
	d := crashState(t, nil)
	d.hook = func(op string) {
		if op == "start:old-id" {
			d.healthByID = map[string]docker.HealthStatus{"old-id": docker.HealthStarting}
		}
	}
	u := fastUpdater(d)
	u.HealthTimeout = 20 * time.Millisecond
	u.Journal = journalWith(JournalEntry{Phase: PhaseStarted, HealthTimeout: time.Second})

	start := time.Now()
	r := recoverOne(t, u, d)
	if r.Action != RecoveryFailed {
		t.Fatalf("an old container that never turns healthy must fail recovery: %s err %v", r.Action, r.Err)
	}
	if el := time.Since(start); el < 800*time.Millisecond {
		t.Fatalf("recovery gave up after %v; the journaled 1s health timeout was ignored", el)
	}
}

// A journal written before the field existed decodes to 0 (the default).
func TestJournalEntry_HealthTimeoutBackwardCompatible(t *testing.T) {
	var e JournalEntry
	if err := json.Unmarshal([]byte(`{"container":"app","old_id":"o","phase":"started"}`), &e); err != nil || e.HealthTimeout != 0 {
		t.Fatalf("err %v timeout %v", err, e.HealthTimeout)
	}
}
