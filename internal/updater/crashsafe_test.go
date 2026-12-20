package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// Tests for U10i (correctness sweep H8 and M1): the apply lock, the
// detached recreate context, the apply journal, restart policy handling
// and startup recovery.

// policyDocker adds the two calls crash safety needs to outcomeDocker:
// restart policy updates (applied to the stored HostConfig) and a
// container listing built from the stored containers.
type policyDocker struct {
	*outcomeDocker
	mu         sync.Mutex
	policyOps  []string
	failPolicy bool
	// lostPolicy applies the first policy change but reports it failed (a
	// response lost on the way back).
	lostPolicy bool
	// created marks containers that exist but were never started.
	created map[string]bool
}

func newPolicyDocker(policy string) *policyDocker {
	d := &policyDocker{outcomeDocker: newOutcomeDocker()}
	if policy != "" {
		setPolicy(d.old(), docker.RestartPolicy{Name: policy})
	}
	return d
}

func setPolicy(c *docker.ContainerInspect, p docker.RestartPolicy) {
	hc := map[string]any{}
	_ = json.Unmarshal(c.HostConfig, &hc)
	hc["RestartPolicy"] = p
	c.HostConfig, _ = json.Marshal(hc)
}

func (p *policyDocker) UpdateRestartPolicy(_ context.Context, id string, rp docker.RestartPolicy) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.policyOps = append(p.policyOps, id+"="+rp.Name)
	p.ops = append(p.ops, "policy:"+id+"="+rp.Name)
	if p.failPolicy {
		return errors.New("injected policy failure")
	}
	if c, ok := p.containers[id]; ok {
		setPolicy(c, rp)
	}
	if p.lostPolicy {
		p.lostPolicy = false
		return errors.New("injected lost response")
	}
	return nil
}

func (p *policyDocker) ListContainers(_ context.Context, _ bool) ([]docker.Container, error) {
	var out []docker.Container
	for key, c := range p.containers {
		if key != c.ID || p.removed(c.ID) {
			continue
		}
		state := "exited"
		switch {
		case c.Running:
			state = "running"
		case p.created[c.ID]:
			state = "created"
		}
		out = append(out, docker.Container{ID: c.ID, Name: c.NameWithoutSlash(), Image: c.ImageRef, State: state})
	}
	return out, nil
}

func (p *policyDocker) removed(id string) bool {
	for _, op := range p.ops {
		if op == "remove:"+id {
			return true
		}
	}
	return false
}

// recordingJournal keeps entries in memory and records every phase write.
type recordingJournal struct {
	mu      sync.Mutex
	entries map[string]JournalEntry
	phases  []string
	failPut bool
	failDel bool
	deleted []string
}

func newRecordingJournal() *recordingJournal {
	return &recordingJournal{entries: map[string]JournalEntry{}}
}

func (j *recordingJournal) Put(e JournalEntry) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failPut {
		return errors.New("disk full")
	}
	j.entries[e.OldID] = e
	ph := string(e.Phase)
	if e.NewID != "" {
		ph += "+new"
	}
	j.phases = append(j.phases, ph)
	return nil
}

func (j *recordingJournal) Delete(id string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failDel {
		return errors.New("read-only file system")
	}
	delete(j.entries, id)
	j.deleted = append(j.deleted, id)
	return nil
}

func (j *recordingJournal) List() ([]JournalEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []JournalEntry
	for _, e := range j.entries {
		out = append(out, e)
	}
	return out, nil
}

func healthyTimeline(int) docker.HealthStatus { return docker.HealthNone }

// --- apply lock ------------------------------------------------------------

// gatedStop blocks the first stop until released, counting how many
// updates are inside the recreate section at once.
type gatedStop struct {
	*outcomeDocker
	mu       sync.Mutex
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	entered  chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (g *gatedStop) StopContainer(ctx context.Context, id string, t int) error {
	n := g.inFlight.Add(1)
	defer g.inFlight.Add(-1)
	for {
		m := g.maxSeen.Load()
		if n <= m || g.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	g.once.Do(func() {
		close(g.entered)
		<-g.release
	})
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.StopContainer(ctx, id, t)
}

func (g *gatedStop) InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.InspectContainer(ctx, id)
}

func (g *gatedStop) PullImage(ctx context.Context, ref string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.PullImage(ctx, ref)
}

func (g *gatedStop) RenameContainer(ctx context.Context, id, name string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.RenameContainer(ctx, id, name)
}

func (g *gatedStop) CreateContainer(ctx context.Context, name string, cfg docker.CreateContainerConfig) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.CreateContainer(ctx, name, cfg)
}

func (g *gatedStop) StartContainer(ctx context.Context, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.StartContainer(ctx, id)
}

func (g *gatedStop) RemoveContainer(ctx context.Context, id string, force bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomeDocker.RemoveContainer(ctx, id, force)
}

// Two updates started at once (the scheduler and POST /api/v1/scans, H8)
// run one after the other, even through two separate Updater values.
func TestApplyLock_ConcurrentUpdatesSerialise(t *testing.T) {
	d := &gatedStop{outcomeDocker: newOutcomeDocker(), entered: make(chan struct{}), release: make(chan struct{})}
	d.healthTimeline = healthyTimeline
	a, b := fastUpdater(d), fastUpdater(d)

	var wg sync.WaitGroup
	results := make([]Result, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = a.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	}()
	<-d.entered // the first update is inside its stop
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[1] = b.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	}()
	time.Sleep(50 * time.Millisecond) // give the second a chance to race
	close(d.release)
	wg.Wait()

	if got := d.maxSeen.Load(); got != 1 {
		t.Fatalf("%d updates were inside the recreate at once, want 1", got)
	}
	if results[0].Outcome != OutcomeApplied {
		t.Errorf("first update: %q (%v)", results[0].Outcome, results[0].Err)
	}
}

// A caller that gives up while another update holds the lock returns
// before touching anything.
func TestApplyLock_WaitHonoursContext(t *testing.T) {
	applySem <- struct{}{} // another update is running
	defer func() { <-applySem }()

	d := newOutcomeDocker()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	res := fastUpdater(d).ApplyWithOptions(ctx, "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	if res.Outcome != OutcomeFailed || res.Err == nil {
		t.Fatalf("Outcome = %q, err %v; want failed with an error", res.Outcome, res.Err)
	}
	if len(d.ops) != 0 {
		t.Fatalf("Docker was touched while waiting for the lock: %v", d.ops)
	}
}

// A second process holding the data directory's lock file keeps this one
// from updating.
func TestApplyLock_FileLockExcludesOtherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), LockFileName)
	release, held, err := tryFileLock(path)
	if err != nil || !held {
		t.Fatalf("take lock: held=%v err=%v", held, err)
	}
	d := newOutcomeDocker()
	u := fastUpdater(d)
	u.LockPath = path
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	res := u.ApplyWithOptions(ctx, "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	if res.Err == nil || !strings.Contains(res.Err.Error(), "another bulwark process") {
		t.Fatalf("want a wait-for-other-process error, got %v", res.Err)
	}
	if len(d.ops) != 0 {
		t.Fatalf("Docker was touched: %v", d.ops)
	}

	release()
	d.healthTimeline = healthyTimeline
	res = u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
}

// --- detached recreate -------------------------------------------------------

type cancelOnStart struct {
	*outcomeDocker
	cancel context.CancelFunc
}

func (c *cancelOnStart) StartContainer(ctx context.Context, id string) error {
	c.cancel()
	return c.outcomeDocker.StartContainer(ctx, id)
}

// A caller context cancelled just as the new container starts (a scan
// timeout or shutdown mid-health-wait) does not cut the health wait short
// into a rollback: the update finishes on its own context.
func TestDetached_CancelDuringStartAndHealth_StillApplied(t *testing.T) {
	d := newOutcomeDocker()
	d.honourCtx = true
	d.healthTimeline = healthyTimeline
	ctx, cancel := context.WithCancel(context.Background())
	res := fastUpdater(&cancelOnStart{outcomeDocker: d, cancel: cancel}).
		ApplyWithOptions(ctx, "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
}

// A caller that has already given up before the stop gets no recreate:
// only the section from the stop on is detached.
func TestDetached_CancelledBeforeStop_NoMutation(t *testing.T) {
	d := newOutcomeDocker()
	snap := &fakeSnapshotBackend{}
	ctx, cancel := context.WithCancel(context.Background())
	u := fastUpdater(&cancelOnPull{outcomeDocker: d, cancel: cancel})
	u.Snapshots = snap
	res := u.ApplyWithOptions(ctx, "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeFailed)
	if !errors.Is(res.Err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", res.Err)
	}
	for _, op := range d.ops {
		if strings.HasPrefix(op, "stop") || strings.HasPrefix(op, "rename") {
			t.Fatalf("container changed after the caller gave up: %v", d.ops)
		}
	}
	if len(snap.destroyed) != 1 {
		t.Errorf("snapshot leaked: destroyed=%v", snap.destroyed)
	}
}

type cancelOnPull struct {
	*outcomeDocker
	cancel context.CancelFunc
}

func (c *cancelOnPull) PullImage(ctx context.Context, ref string) error {
	c.cancel()
	return c.outcomeDocker.PullImage(ctx, ref)
}

// --- journal -------------------------------------------------------------------

func TestJournal_PhasesInOrderAndClearedOnSuccess(t *testing.T) {
	d := newPolicyDocker("")
	d.healthTimeline = healthyTimeline
	j := newRecordingJournal()
	u := fastUpdater(d)
	u.Journal = j
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)

	want := "stopping,recreating,recreating+new,started+new,healthy+new"
	if got := strings.Join(j.phases, ","); got != want {
		t.Fatalf("journal phases = %s, want %s", got, want)
	}
	if len(j.entries) != 0 || len(j.deleted) != 1 {
		t.Fatalf("journal not cleared: entries=%v deleted=%v", j.entries, j.deleted)
	}
}

func TestJournal_ClearedAfterRollbackToo(t *testing.T) {
	d := newPolicyDocker("")
	d.healthTimeline = unhealthyAfterStart
	j := newRecordingJournal()
	u := fastUpdater(d)
	u.Journal = j
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRolledBack)
	if len(j.entries) != 0 {
		t.Fatalf("journal entry left after a reported rollback: %v", j.entries)
	}
}

// An update that cannot be journaled is not started, and its snapshot is
// not leaked.
func TestJournal_PutFailureAbortsBeforeStop(t *testing.T) {
	d := newPolicyDocker("")
	j := newRecordingJournal()
	j.failPut = true
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeFailed)
	if containsOp(d.ops, "stop:old-id") {
		t.Fatalf("stopped the container without a journal entry: %v", d.ops)
	}
	if len(snap.destroyed) != 1 {
		t.Errorf("snapshot leaked: destroyed=%v", snap.destroyed)
	}
}

func TestFileJournal_RoundTripAndCorruptIsAnError(t *testing.T) {
	dir := t.TempDir()
	j := NewFileJournal(dir)
	if got, err := j.List(); err != nil || len(got) != 0 {
		t.Fatalf("empty journal: %v %v", got, err)
	}
	e := JournalEntry{Container: "app", OldID: "old-id", Phase: PhaseStarted, NewID: "new-id", SnapshotID: "tank/app@x", RestartPolicy: docker.RestartPolicy{Name: "always"}}
	if err := j.Put(e); err != nil {
		t.Fatal(err)
	}
	e.Phase = PhaseHealthy
	if err := j.Put(e); err != nil {
		t.Fatal(err)
	}
	got, err := NewFileJournal(dir).List()
	if err != nil || len(got) != 1 || got[0].Phase != PhaseHealthy || got[0].RestartPolicy.Name != "always" {
		t.Fatalf("reload: %+v %v", got, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, JournalFileName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("journal file mode: %v %v", fi, err)
	}
	if err := j.Delete("old-id"); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.List(); len(got) != 0 {
		t.Fatalf("delete: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, JournalFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.List(); err == nil {
		t.Fatal("a corrupt journal must be an error, not an empty one")
	}
}

// --- restart policy --------------------------------------------------------------

func TestRestartPolicy_ClearedWhileStoppedAndGoneOnSuccess(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = healthyTimeline
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeApplied)
	if got := strings.Join(d.policyOps, ","); got != "old-id=no" {
		t.Fatalf("policy ops = %s, want old-id=no", got)
	}
	stop, policy, rename := indexOf(d.ops, "stop:old-id"), indexOf(d.ops, "policy:old-id=no"), indexOf(d.ops, "rename:old-id->app-bulwark-old")
	if !(stop < policy && policy < rename) {
		t.Fatalf("policy must be cleared after the stop and before the rename: %v", d.ops)
	}
}

func TestRestartPolicy_RestoredBeforeRollbackStart(t *testing.T) {
	d := newPolicyDocker("unless-stopped")
	d.healthTimeline = unhealthyAfterStart
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRolledBack)
	if got := d.old().RestartPolicy().Name; got != "unless-stopped" {
		t.Fatalf("old container's restart policy after rollback = %q, want unless-stopped", got)
	}
	restore := indexOf(d.ops, "policy:old-id=unless-stopped")
	start := lastIndexOf(d.ops, "start:old-id")
	if restore < 0 || start < restore {
		t.Fatalf("policy must be restored before the old container starts: %v", d.ops)
	}
}

// The U10d hand-over: an old container left stopped because its data
// could not be restored must not be started by the daemon on a reboot.
func TestRestartPolicy_StaysNoWhenLeftStoppedOnUnrestoredData(t *testing.T) {
	d := newPolicyDocker("always")
	d.healthTimeline = unhealthyAfterStart
	u := fastUpdater(d)
	u.Snapshots = &fakeSnapshotBackend{failOnRestore: true}
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if d.old().Running {
		t.Fatal("old container started on unrestored data")
	}
	if got := d.old().RestartPolicy().Name; got != "no" {
		t.Fatalf("restart policy of the stopped old container = %q, want no", got)
	}
}

// A rename failure restarts the old container with its policy put back.
func TestRestartPolicy_RestoredAfterRenameFailure(t *testing.T) {
	d := newPolicyDocker("always")
	d.failNth["rename"] = 1
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeStopFailedRestored)
	if got := d.old().RestartPolicy().Name; got != "always" || !d.old().Running {
		t.Fatalf("after a rename failure: policy %q running %v; want always, running", got, d.old().Running)
	}
}

// A failed policy clear stops the update before the rename: going on would
// leave an old container a daemon restart starts beside its replacement.
// The clear may have applied with its response lost, so the policy is put
// back.
func TestRestartPolicy_ClearFailureAbortsAndRestartsOld(t *testing.T) {
	d := newPolicyDocker("always")
	d.lostPolicy = true
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeStopFailedRestored)
	if !strings.Contains(res.Err.Error(), "restart policy") {
		t.Errorf("err = %v", res.Err)
	}
	if containsOp(d.ops, "rename:old-id->app-bulwark-old") || !d.old().Running {
		t.Fatalf("want no rename and the old container running: %v", d.ops)
	}
	if got := d.old().RestartPolicy().Name; got != "always" {
		t.Fatalf("restart policy after a lost clear response = %q, want always", got)
	}
}

// When the policy cannot be put back either, the old container still runs
// and the outcome says the policy is wrong.
func TestRestartPolicy_RestoreFailureKeepsServiceUp(t *testing.T) {
	d := newPolicyDocker("always")
	d.failPolicy = true
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeRollbackFailed)
	if !d.old().Running || !strings.Contains(res.Err.Error(), "is running but") {
		t.Fatalf("running %v err %v", d.old().Running, res.Err)
	}
}

// A journal write that fails right before the new container starts stops
// the update: a stale "recreating" would make recovery destroy the snapshot
// instead of restoring it.
func TestJournal_StartedWriteFailure_NewNeverStarts(t *testing.T) {
	d := newPolicyDocker("")
	d.healthTimeline = healthyTimeline
	j := &failOnPhase{recordingJournal: newRecordingJournal(), phase: PhaseStarted}
	snap := &fakeSnapshotBackend{}
	u := fastUpdater(d)
	u.Journal = j
	u.Snapshots = snap
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{SnapshotTarget: "tank/app"})
	assertOutcome(t, res, OutcomeRolledBack)
	if containsOp(d.ops, "start:new-app") {
		t.Fatalf("new container started without a journal record: %v", d.ops)
	}
	if len(snap.restored) != 0 || len(snap.destroyed) != 1 {
		t.Errorf("never-started new container: want destroy, not restore: restored=%v destroyed=%v", snap.restored, snap.destroyed)
	}
}

type failOnPhase struct {
	*recordingJournal
	phase Phase
}

func (f *failOnPhase) Put(e JournalEntry) error {
	if e.Phase == f.phase {
		return errors.New("disk full")
	}
	return f.recordingJournal.Put(e)
}

// --- self ------------------------------------------------------------------------

func TestSelf_OwnContainerRefusedBeforeAnyChange(t *testing.T) {
	d := newOutcomeDocker()
	u := fastUpdater(d)
	u.SelfID = "old-id"
	res := u.ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeFailed)
	if !strings.Contains(res.Err.Error(), "own container") {
		t.Fatalf("err = %v", res.Err)
	}
	for _, op := range d.ops {
		if !strings.HasPrefix(op, "inspect:") {
			t.Fatalf("own container touched: %v", d.ops)
		}
	}
}

func indexOf(ops []string, want string) int {
	for i, op := range ops {
		if op == want {
			return i
		}
	}
	return -1
}

func lastIndexOf(ops []string, want string) int {
	for i := len(ops) - 1; i >= 0; i-- {
		if ops[i] == want {
			return i
		}
	}
	return -1
}

// A leftover under the preserved name refuses the update before the stop,
// instead of bouncing the service on a rename that must fail.
func TestApply_LeftoverPreservedNameRefusedBeforeStop(t *testing.T) {
	d := newOutcomeDocker()
	d.containers["app-bulwark-old"] = sampleInspect("left-id", "app-bulwark-old", "ghcr.io/owner/app:0.9")
	res := fastUpdater(d).ApplyWithOptions(context.Background(), "old-id", "ghcr.io/owner/app:2.0", ApplyOptions{})
	assertOutcome(t, res, OutcomeFailed)
	if containsOp(d.ops, "stop:old-id") || !strings.Contains(res.Err.Error(), "app-bulwark-old") {
		t.Fatalf("err %v ops %v", res.Err, d.ops)
	}
}

// The detached budget grows with each shared-network dependent: their stop,
// recreate and health wait run in the same section (U09 x U10i).
func TestRecreateBudget_CoversDependents(t *testing.T) {
	u := &Updater{HealthTimeout: 60 * time.Second, HealthInterval: 2 * time.Second}
	base := u.recreateBudget(nil, nil, 0, 0)
	deps := []*netDependent{{name: "a"}, {name: "b", healthTimeout: 5 * time.Minute}}
	got := u.recreateBudget(nil, deps, 0, 0)
	want := base + 2*(u.stopSettleWindow(nil)+4*u.recoveryTimeout()) + u.healthBudget(0, 0) + u.healthBudget(0, 5*time.Minute)
	if got != want {
		t.Fatalf("budget %s, want %s", got, want)
	}
}

// A journal write that fails at the healthy phase means recovery would roll
// the update back: the superseded image is not recorded (it just stays).
func TestApply_HealthyJournalWriteFailsRecordsNoSupersededImage(t *testing.T) {
	f := newCleanupFixture(t, imgID("a"), imgID("b"))
	f.u.Journal = &failOnPhase{recordingJournal: newRecordingJournal(), phase: PhaseHealthy}
	f.update("old-id")
	if recs := f.records(); len(recs) != 0 {
		t.Fatalf("recorded %+v although the healthy phase was not journaled", recs)
	}
}
