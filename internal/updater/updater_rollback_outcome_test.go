package updater

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
)

// Tests for the rollback outcome model (correctness sweep findings C5, C6,
// H6, M4). Each failure path must report what actually happened, never a
// clean rollback it did not achieve, and must never start the old container
// on data whose restore failed.

// outcomeDocker wraps fakeDocker with two behaviours the base fake lacks:
//   - failNth fails only the Nth call (1-based) of an operation, so a test
//     can let the first rename succeed and fail the second (the rename back).
//   - honourCtx makes every mutation return ctx.Err() on a cancelled context,
//     the way the real client does, so a test can prove recovery runs on a
//     context of its own.
//
// A successful stop also marks the container not running, so "is the old
// container running?" can be asserted from state rather than from op order.
type outcomeDocker struct {
	*fakeDocker
	failNth   map[string]int
	calls     map[string]int
	honourCtx bool
}

func newOutcomeDocker() *outcomeDocker {
	fd := &fakeDocker{
		containers: map[string]*docker.ContainerInspect{
			"old-id": sampleInspect("old-id", "app", "ghcr.io/owner/app:1.0"),
		},
		failurePoints: map[string]error{},
	}
	return &outcomeDocker{fakeDocker: fd, failNth: map[string]int{}, calls: map[string]int{}}
}

func (o *outcomeDocker) gate(ctx context.Context, op string) error {
	o.calls[op]++
	if o.honourCtx && ctx.Err() != nil {
		o.ops = append(o.ops, op+":ctx-cancelled")
		return ctx.Err()
	}
	if n, ok := o.failNth[op]; ok && o.calls[op] == n {
		o.ops = append(o.ops, fmt.Sprintf("%s:fail#%d", op, n))
		return fmt.Errorf("injected %s failure on call %d", op, n)
	}
	return nil
}

func (o *outcomeDocker) StopContainer(ctx context.Context, id string, t int) error {
	if err := o.gate(ctx, "stop"); err != nil {
		return err
	}
	if err := o.fakeDocker.StopContainer(ctx, id, t); err != nil {
		return err
	}
	if c, ok := o.containers[id]; ok {
		c.Running = false
	}
	return nil
}

func (o *outcomeDocker) StartContainer(ctx context.Context, id string) error {
	if err := o.gate(ctx, "start"); err != nil {
		return err
	}
	return o.fakeDocker.StartContainer(ctx, id)
}

func (o *outcomeDocker) RemoveContainer(ctx context.Context, id string, force bool) error {
	if err := o.gate(ctx, "remove"); err != nil {
		return err
	}
	return o.fakeDocker.RemoveContainer(ctx, id, force)
}

func (o *outcomeDocker) RenameContainer(ctx context.Context, id, name string) error {
	if err := o.gate(ctx, "rename"); err != nil {
		return err
	}
	return o.fakeDocker.RenameContainer(ctx, id, name)
}

func (o *outcomeDocker) old() *docker.ContainerInspect { return o.containers["old-id"] }

// unhealthyAfterStart makes the new container report Unhealthy, forcing a
// rollback. Inspect call 0 is the initial inspect of the old container.
func unhealthyAfterStart(i int) docker.HealthStatus {
	if i == 0 {
		return docker.HealthNone
	}
	return docker.HealthUnhealthy
}

func fastUpdater(d DockerClient) *Updater {
	return &Updater{
		Docker:          d,
		StartupGrace:    time.Millisecond,
		StabilityWindow: time.Millisecond,
		HealthInterval:  time.Millisecond,
		HealthTimeout:   100 * time.Millisecond,
	}
}

func assertOutcome(t *testing.T, res Result, want Outcome) {
	t.Helper()
	if res.Outcome != want {
		t.Fatalf("Outcome = %q, want %q (err: %v)", res.Outcome, want, res.Err)
	}
	clean := want == OutcomeRolledBack
	if res.RolledBack != clean {
		t.Errorf("RolledBack = %v, want %v for outcome %q", res.RolledBack, clean, want)
	}
	if want != OutcomeApplied && res.Err == nil {
		t.Errorf("outcome %q must carry an error", want)
	}
	if errors.Is(res.Err, ErrRollbackFailed) != (want == OutcomeRollbackFailed) {
		t.Errorf("errors.Is(Err, ErrRollbackFailed) = %v for outcome %q (err: %v)",
			errors.Is(res.Err, ErrRollbackFailed), want, res.Err)
	}
}

// --- outcome on the paths that already worked ------------------------------

func TestOutcome_HappyPathIsApplied(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = func(int) docker.HealthStatus { return docker.HealthNone }
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
}

func TestOutcome_PullFailureIsFailedWithNoMutation(t *testing.T) {
	d := newOutcomeDocker()
	d.failurePoints["pull"] = errors.New("manifest unknown")
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeFailed)
}

func TestOutcome_CleanRollbackIsRolledBack(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRolledBack)
	if len(snap.restored) != 1 {
		t.Errorf("snapshot not restored: %v", snap.restored)
	}
	if !d.old().Running || d.old().NameWithoutSlash() != "app" {
		t.Errorf("old container not back: running=%v name=%q", d.old().Running, d.old().NameWithoutSlash())
	}
}

// --- C5: a failed rollback is not a clean rollback -------------------------

func TestOutcome_RestoreFailure_RollbackFailedAndOldStaysStopped(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	snap := &fakeSnapshotBackend{failOnRestore: true}
	hr := hooks.NewFakeRunner()
	hr.On("/hooks/rb.sh", nil, nil)
	u := fastUpdater(d)
	u.Snapshots = snap
	u.Hooks = hr
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app", RollbackHook: "/hooks/rb.sh"})

	assertOutcome(t, res, OutcomeRollbackFailed)
	if containsOp(d.ops, "start:old-id") {
		t.Fatalf("old container was started on un-restored data\nops: %v", d.ops)
	}
	if d.old().Running {
		t.Error("old container must stay stopped after a failed data restore")
	}
	// Renamed back so the operator finds it under its own name, and so a
	// startup reconcile of "-bulwark-old" leftovers never auto-starts it.
	if got := d.old().NameWithoutSlash(); got != "app" {
		t.Errorf("old container name = %q, want %q", got, "app")
	}
	// The snapshot is the operator's only path to recover the data.
	if len(snap.destroyed) != 0 {
		t.Errorf("snapshot destroyed after failed restore: %v", snap.destroyed)
	}
	for _, want := range []string{"restore snapshot", "left stopped", res.SnapshotID} {
		if !strings.Contains(res.Err.Error(), want) {
			t.Errorf("error %q does not mention %q", res.Err, want)
		}
	}
	// The rollback hook still fires so on-call is paged.
	if len(hr.Calls()) != 1 {
		t.Errorf("rollback hook calls = %d, want 1", len(hr.Calls()))
	}
}

func TestOutcome_SecondRenameFailure_RollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	d.failNth["rename"] = 2 // the rename back to the original name
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})

	assertOutcome(t, res, OutcomeRollbackFailed)
	if !strings.Contains(res.Err.Error(), "rename old back") {
		t.Errorf("error %q does not name the rename-back failure", res.Err)
	}
	// Data was not touched (no snapshot) so the old container is started
	// under its preserved name: the service is up, the report is honest.
	if !d.old().Running {
		t.Error("old container should run under its preserved name")
	}
}

func TestOutcome_OldStartFailureDuringRollback_RollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.failurePoints["start"] = errors.New("oom") // new start and old start both fail
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if !strings.Contains(res.Err.Error(), "start old") {
		t.Errorf("error %q does not name the failed restart", res.Err)
	}
}

func TestOutcome_NewContainerNotRemoved_RollbackFailedNoRestoreNoStart(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	d.failurePoints["remove"] = errors.New("device busy")
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})

	assertOutcome(t, res, OutcomeRollbackFailed)
	// The new container may still hold the data and the name: restoring
	// under it or starting a second instance on the same data is worse
	// than stopping here.
	if len(snap.restored) != 0 {
		t.Errorf("restored data under a container that may still exist: %v", snap.restored)
	}
	if containsOp(d.ops, "start:old-id") {
		t.Errorf("started old container while new one may still exist\nops: %v", d.ops)
	}
}

// --- C6: a stop failure must not leave the service down ---------------------

func TestOutcome_StopFailure_OldContainerKeptRunning(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["stop"] = 1
	d.old().Running = false // the daemon got part way: the container is down
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})

	assertOutcome(t, res, OutcomeStopFailedRestored)
	if !d.old().Running {
		t.Fatalf("old container left down after stop failure\nops: %v", d.ops)
	}
	if len(snap.destroyed) != 1 {
		t.Errorf("snapshot leaked after stop failure: destroyed=%v", snap.destroyed)
	}
}

// A caller context cancelled the moment the stop begins (the H8 scan
// timeout case) no longer reaches the recreate: it runs on a detached
// context, so the update finishes instead of stranding the service.
func TestOutcome_CancelledAtStop_UpdateStillFinishes(t *testing.T) {
	d := newOutcomeDocker()
	d.honourCtx = true
	d.healthTimeline = func(int) docker.HealthStatus { return docker.HealthNone }
	ctx, cancel := context.WithCancel(context.Background())
	stopper := &cancelOnStop{outcomeDocker: d, cancel: cancel}
	res := fastUpdater(stopper).ApplyWithOptions(ctx, "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})

	assertOutcome(t, res, OutcomeApplied)
	for _, op := range d.ops {
		if strings.HasSuffix(op, ":ctx-cancelled") {
			t.Fatalf("a recreate step saw the cancelled caller context: %v", d.ops)
		}
	}
}

type cancelOnStop struct {
	*outcomeDocker
	cancel context.CancelFunc
}

func (c *cancelOnStop) StopContainer(ctx context.Context, id string, t int) error {
	c.cancel()
	return c.outcomeDocker.StopContainer(ctx, id, t)
}

func TestOutcome_StopFailureAndRestartFails_RollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["stop"] = 1
	d.failurePoints["start"] = errors.New("daemon gone")
	d.old().Running = false
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRollbackFailed)
}

func TestOutcome_StopFailure_RestartReturnsOKButNotRunning_RollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["stop"] = 1
	d.old().Running = false
	lying := &startNoop{outcomeDocker: d}
	res := fastUpdater(lying).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRollbackFailed)
}

// startNoop accepts a start without the container coming up (a 304 from a
// container the daemon is still killing, for example).
type startNoop struct{ *outcomeDocker }

func (s *startNoop) StartContainer(_ context.Context, id string) error {
	s.ops = append(s.ops, "start-noop:"+id)
	return nil
}

// --- M4: rename failure restarts and checks, and does not leak ------------

func TestOutcome_RenameFailure_RestartedAndSnapshotDestroyed(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["rename"] = 1
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})

	assertOutcome(t, res, OutcomeStopFailedRestored)
	if !d.old().Running {
		t.Error("old container not restarted after rename failure")
	}
	if len(snap.destroyed) != 1 {
		t.Errorf("snapshot leaked on rename failure: destroyed=%v", snap.destroyed)
	}
}

func TestOutcome_RenameFailureAndRestartFails_RollbackFailed(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["rename"] = 1
	d.failurePoints["start"] = errors.New("daemon gone")
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRollbackFailed)
}

// --- H6: the data restore has its own deadline -----------------------------

// slowRestoreBackend models a restore that needs `takes` of wall time: it
// fails the way a killed restore would when its context deadline is
// shorter than that, and succeeds otherwise. No real waiting.
type slowRestoreBackend struct {
	fakeSnapshotBackend
	takes    time.Duration
	declared time.Duration // 0 = backend does not declare a restore timeout
	sawLeft  time.Duration
}

func (s *slowRestoreBackend) Restore(ctx context.Context, id string) error {
	if dl, ok := ctx.Deadline(); ok {
		s.sawLeft = time.Until(dl)
		if s.sawLeft < s.takes {
			return fmt.Errorf("restore killed: %w", context.DeadlineExceeded)
		}
	} else {
		s.sawLeft = -1
	}
	return s.fakeSnapshotBackend.Restore(ctx, id)
}

type declaringRestoreBackend struct{ *slowRestoreBackend }

func (d declaringRestoreBackend) RestoreTimeout() time.Duration { return d.declared }

func TestOutcome_FiveMinuteRestoreCompletes(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	snap := &slowRestoreBackend{takes: 5 * time.Minute}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRolledBack)
	if snap.sawLeft < 0 {
		t.Error("restore ran with no deadline at all; a hung restore would block forever")
	}
}

func TestOutcome_BackendDeclaredRestoreTimeoutIsUsed(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	slow := &slowRestoreBackend{takes: 3 * time.Hour, declared: 4 * time.Hour}
	u := fastUpdater(d)
	u.Snapshots = declaringRestoreBackend{slow}
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRolledBack)
	if slow.sawLeft <= 3*time.Hour {
		t.Errorf("declared 4h restore timeout not honoured: deadline left %s", slow.sawLeft)
	}
}

func TestOutcome_RestoreTimeoutExceeded_RollbackFailedOldStopped(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	slow := &slowRestoreBackend{takes: time.Hour, declared: time.Minute}
	u := fastUpdater(d)
	u.Snapshots = declaringRestoreBackend{slow}
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if d.old().Running {
		t.Error("old container started on a half-restored tree")
	}
}

// --- review follow-ups -------------------------------------------------------

// settlingDocker reports the old container Running for the first `downAfter`
// inspects after a failed stop, then not running: the daemon finishing a
// stop the client already gave up on. A start before that point would get
// a 304 and the container would then die.
type settlingDocker struct {
	*outcomeDocker
	downAfter  int
	inspects   int
	stopFailed bool
}

func (s *settlingDocker) StopContainer(ctx context.Context, id string, t int) error {
	err := s.outcomeDocker.StopContainer(ctx, id, t)
	if err != nil && id == "old-id" {
		s.stopFailed = true
	}
	return err
}

func (s *settlingDocker) InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error) {
	if s.stopFailed && id == "old-id" {
		s.inspects++
		if s.inspects == s.downAfter {
			s.old().Running = false // the daemon's SIGKILL lands
			s.ops = append(s.ops, "daemon-killed:old-id")
		}
	}
	return s.outcomeDocker.InspectContainer(ctx, id)
}

func TestOutcome_StopTimeoutRace_RestartsAfterDaemonFinishesStop(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["stop"] = 1 // client timeout; container still Running
	sd := &settlingDocker{outcomeDocker: d, downAfter: 3}
	u := fastUpdater(sd)
	u.stopSettle = time.Minute
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})

	assertOutcome(t, res, OutcomeStopFailedRestored)
	killed, started := -1, -1
	for i, op := range d.ops {
		switch op {
		case "daemon-killed:old-id":
			killed = i
		case "start:old-id":
			started = i
		}
	}
	if killed < 0 || started < killed {
		t.Fatalf("restart happened before the daemon finished the stop (killed=%d started=%d)\nops: %v", killed, started, d.ops)
	}
	if !d.old().Running {
		t.Error("old container not running after recovery")
	}
}

func TestOutcome_StopFailedButStillRunning_LeftRunningAfterWindow(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["stop"] = 1 // daemon refused; container never stops
	u := fastUpdater(d)
	u.stopSettle = 5 * time.Millisecond
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeStopFailedRestored)
	if !d.old().Running {
		t.Error("old container should still be running")
	}
}

func TestOutcome_StopSettleWindowCoversContainerStopTimeout(t *testing.T) {
	u := &Updater{StopTimeoutSec: 20}
	insp := sampleInspect("old-id", "app", "x:1")
	if got := u.stopSettleWindow(insp); got != 35*time.Second {
		t.Errorf("window = %s, want 35s (configured 20s + 15s margin)", got)
	}
	insp.Config = []byte(`{"Image":"x:1","StopTimeout":90}`)
	if got := u.stopSettleWindow(insp); got != 105*time.Second {
		t.Errorf("window = %s, want 105s (container StopTimeout 90s + 15s)", got)
	}
	if got := (&Updater{}).stopSettleWindow(nil); got != 25*time.Second {
		t.Errorf("window = %s, want 25s (engine default 10s + 15s)", got)
	}
}

// renameAppliedDocker applies the first rename but returns an error, as a
// client timeout after the daemon acted would.
type renameAppliedDocker struct{ *outcomeDocker }

func (r *renameAppliedDocker) RenameContainer(ctx context.Context, id, name string) error {
	r.calls["rename"]++
	_ = r.fakeDocker.RenameContainer(ctx, id, name)
	if r.calls["rename"] == 1 {
		return errors.New("client timeout")
	}
	return nil
}

func TestOutcome_RenameAppliedButReportedFailed_RenamedBack(t *testing.T) {
	d := newOutcomeDocker()
	res := fastUpdater(&renameAppliedDocker{d}).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeStopFailedRestored)
	if got := d.old().NameWithoutSlash(); got != "app" {
		t.Errorf("old container left as %q, want %q", got, "app")
	}
}

func TestOutcome_CreateFailure_NoRestoreSnapshotDestroyed(t *testing.T) {
	d := newOutcomeDocker()
	d.failurePoints["create"] = errors.New("bad config")
	snap := &fakeSnapshotBackend{failOnRestore: true} // a restore would fail
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	// No new container ever existed, so the data is untouched: no restore,
	// and a clean rollback with the old container running.
	assertOutcome(t, res, OutcomeRolledBack)
	if !d.old().Running {
		t.Error("old container not running")
	}
	if len(snap.destroyed) != 1 {
		t.Errorf("unused snapshot not destroyed: %v", snap.destroyed)
	}
}

func TestOutcome_RollbackErrorsKeepTheirType(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	slow := &slowRestoreBackend{takes: time.Hour, declared: time.Minute}
	u := fastUpdater(d)
	u.Snapshots = declaringRestoreBackend{slow}
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	if !errors.Is(res.Err, context.DeadlineExceeded) {
		t.Errorf("restore timeout not reachable via errors.Is: %v", res.Err)
	}
	if strings.Contains(res.Err.Error(), "\n") {
		t.Errorf("rollback error spans lines: %q", res.Err)
	}
}

// --- review round 2 ---------------------------------------------------------

// orderedSnapshots logs Destroy into the docker op log so tests can assert
// the snapshot is destroyed only after the old container is back.
type orderedSnapshots struct {
	fakeSnapshotBackend
	d *outcomeDocker
}

func (o *orderedSnapshots) Destroy(ctx context.Context, id string) error {
	o.d.ops = append(o.d.ops, "destroy:"+id)
	return o.fakeSnapshotBackend.Destroy(ctx, id)
}

func assertDestroyAfterStart(t *testing.T, ops []string) {
	t.Helper()
	started, destroyed := -1, -1
	for i, op := range ops {
		if op == "start:old-id" {
			started = i
		}
		if strings.HasPrefix(op, "destroy:") {
			destroyed = i
		}
	}
	if started < 0 || destroyed < 0 || destroyed < started {
		t.Errorf("snapshot destroyed before the old container restarted (start=%d destroy=%d)\nops: %v", started, destroyed, ops)
	}
}

func TestOutcome_RenameFailure_DestroyAfterRestart(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["rename"] = 1
	u := fastUpdater(d)
	u.Snapshots = &orderedSnapshots{d: d}
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeStopFailedRestored)
	assertDestroyAfterStart(t, d.ops)
}

func TestOutcome_CreateFailure_DestroyAfterRestartAndHookNotHandedIt(t *testing.T) {
	d := newOutcomeDocker()
	d.failurePoints["create"] = errors.New("bad config")
	hr := hooks.NewFakeRunner()
	hr.On("/hooks/rb.sh", nil, nil)
	u := fastUpdater(d)
	u.Snapshots = &orderedSnapshots{d: d}
	u.Hooks = hr
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app", RollbackHook: "/hooks/rb.sh"})
	assertOutcome(t, res, OutcomeRolledBack)
	assertDestroyAfterStart(t, d.ops)
	if calls := hr.Calls(); len(calls) != 1 || calls[0].Ctx.SnapshotID != "" {
		t.Errorf("rollback hook handed a destroyed snapshot: %+v", calls)
	}
}

// flakyInspect fails the first old-container inspect after a failed stop.
type flakyInspect struct {
	*outcomeDocker
	failed bool
}

func (f *flakyInspect) InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error) {
	if id == "old-id" && f.calls["stop"] > 0 && !f.failed {
		f.failed = true
		f.ops = append(f.ops, "inspect-fail:old-id")
		return nil, errors.New("daemon busy")
	}
	return f.outcomeDocker.InspectContainer(ctx, id)
}

func TestOutcome_StopFailure_InspectErrorStillRestarts(t *testing.T) {
	d := newOutcomeDocker()
	d.failNth["stop"] = 1
	d.old().Running = false
	u := fastUpdater(&flakyInspect{outcomeDocker: d})
	u.stopSettle = time.Minute
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeStopFailedRestored)
	if !containsOp(d.ops, "inspect-fail:old-id") || !d.old().Running {
		t.Errorf("inspect error stopped the restart\nops: %v", d.ops)
	}
}

// renameBackApplied applies the rename back (second rename) but reports an error.
type renameBackApplied struct{ *outcomeDocker }

func (r *renameBackApplied) RenameContainer(ctx context.Context, id, name string) error {
	r.calls["rename"]++
	_ = r.fakeDocker.RenameContainer(ctx, id, name)
	if r.calls["rename"] == 2 {
		return errors.New("client timeout")
	}
	return nil
}

func TestOutcome_RenameBackAppliedButReportedFailed_CleanRollback(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	res := fastUpdater(&renameBackApplied{d}).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRolledBack)
}

// refusingRestore models a backend that refuses to restore rather than
// failing part way (ZFS with newer foreign snapshots, Proxmox manual-only):
// Restore returns a wrapped sentinel without touching data.
type refusingRestore struct{ fakeSnapshotBackend }

var errRefused = errors.New("backend refuses rollback")

func (r *refusingRestore) Restore(_ context.Context, id string) error {
	return fmt.Errorf("%w: %s", errRefused, id)
}

func TestOutcome_BackendRefusesRestore_RollbackFailedSentinelKept(t *testing.T) {
	d := newOutcomeDocker()
	d.healthTimeline = unhealthyAfterStart
	snap := &refusingRestore{}
	u := fastUpdater(d)
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0",
		ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if !errors.Is(res.Err, errRefused) {
		t.Errorf("backend refusal not reachable via errors.Is: %v", res.Err)
	}
	if d.old().Running {
		t.Error("old container started although its data was never restored")
	}
	if len(snap.destroyed) != 0 {
		t.Errorf("snapshot destroyed after a refused restore: %v", snap.destroyed)
	}
}

// slowStopDocker records the context of the rollback's stop of the new
// container and the context of the forced remove that follows it.
type slowStopDocker struct {
	*outcomeDocker
	stopCtx       context.Context
	removeCtx     context.Context
	removeCtxLive bool
}

func (s *slowStopDocker) StopContainer(ctx context.Context, id string, t int) error {
	if strings.HasPrefix(id, "new-") {
		// A stop that waited out a grace period longer than the recovery
		// budget: the docker client gives up when its context expires.
		s.stopCtx = ctx
		return fmt.Errorf("docker: POST /containers/%s/stop: timed out: %w", id, context.DeadlineExceeded)
	}
	return s.outcomeDocker.StopContainer(ctx, id, t)
}

func (s *slowStopDocker) RemoveContainer(ctx context.Context, id string, force bool) error {
	if strings.HasPrefix(id, "new-") {
		s.removeCtx = ctx
		s.removeCtxLive = ctx.Err() == nil
	}
	return s.outcomeDocker.RemoveContainer(ctx, id, force)
}

// U07: with no blanket client timeout, the rollback's stop of the new
// container can use its whole recovery context. The forced remove that
// follows must not inherit that (by then expired) context.
func TestOutcome_RollbackRemoveNewHasItsOwnDeadline(t *testing.T) {
	d := &slowStopDocker{outcomeDocker: newOutcomeDocker()}
	d.healthTimeline = unhealthyAfterStart
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRolledBack)
	if d.stopCtx == nil || d.removeCtx == nil {
		t.Fatalf("rollback did not stop and remove the new container: ops %v", d.ops)
	}
	if d.removeCtx == d.stopCtx {
		t.Fatal("forced remove reused the stop's context; a stop that used up its deadline would strand the new container")
	}
	if !d.removeCtxLive {
		t.Error("forced remove ran on an expired context")
	}
	if d.stopCtx.Err() == nil {
		t.Error("stop context not released")
	}
}

// The new container inherits the old one's stop_grace_period. The
// rollback's stop of it must get at least that long: cut short, the forced
// remove SIGKILLs a database partway through a clean shutdown.
func TestOutcome_RollbackStopNewCoversContainerGrace(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		want   time.Duration
	}{
		{"stop_grace_period 90s", `{"Image":"new","StopTimeout":90}`, 90 * time.Second},
		{"wait forever is bounded", `{"Image":"new","StopTimeout":-1}`, docker.MaxStopGrace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &slowStopDocker{outcomeDocker: newOutcomeDocker()}
			d.healthTimeline = unhealthyAfterStart
			cd := &configKeepingDocker{slowStopDocker: d, config: []byte(tc.config)}
			res := fastUpdater(cd).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
			assertOutcome(t, res, OutcomeRolledBack)
			dl, ok := d.stopCtx.Deadline()
			if !ok {
				t.Fatal("rollback stop has no deadline")
			}
			if left := time.Until(dl); left < tc.want {
				t.Errorf("rollback stop deadline %s away, want at least %s", left, tc.want)
			}
		})
	}
}

// configKeepingDocker gives the created container a chosen Config.
type configKeepingDocker struct {
	*slowStopDocker
	config []byte
}

func (c *configKeepingDocker) CreateContainer(ctx context.Context, name string, cfg docker.CreateContainerConfig) (string, error) {
	id, err := c.slowStopDocker.CreateContainer(ctx, name, cfg)
	if err == nil {
		c.containers[id].Config = c.config
	}
	return id, err
}

func TestStopSettleWindow_WaitForeverIsBounded(t *testing.T) {
	insp := sampleInspect("old-id", "app", "x:1")
	insp.Config = []byte(`{"Image":"x:1","StopTimeout":-1}`)
	if got, want := (&Updater{}).stopSettleWindow(insp), docker.MaxStopGrace+15*time.Second; got != want {
		t.Errorf("window = %s, want %s (same bound the docker client uses)", got, want)
	}
}
