package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// A manual (API or dashboard) cycle in flight at shutdown: Drain cancels its
// context, so it starts no further update, and does not return until the
// cycle has.
func TestSerializedScans_DrainCancelsAndWaitsForManualCycle(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var sawCancel atomic.Bool
	scans := serializeScans(func(ctx context.Context, _ *api.ScanFilter) error {
		close(started)
		<-ctx.Done()
		sawCancel.Store(true)
		<-release // an update past its stop runs on to its own deadline
		return ctx.Err()
	})
	cycleDone := make(chan error, 1)
	// The API handler runs the trigger on a background context of its own.
	go func() { cycleDone <- scans.TryRun(context.Background()) }()
	<-started

	drained := make(chan struct{})
	go func() { scans.Drain(); close(drained) }()
	deadline := time.Now().Add(2 * time.Second)
	for !sawCancel.Load() {
		if time.Now().After(deadline) {
			t.Fatal("Drain did not cancel the running manual cycle")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-drained:
		t.Fatal("Drain returned while the manual cycle was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("Drain did not return after the cycle finished")
	}
	if err := <-cycleDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cycle error = %v, want context.Canceled", err)
	}
}

// After shutdown began no cycle starts, whichever way it is triggered.
func TestSerializedScans_NoCycleStartsAfterDrain(t *testing.T) {
	var calls atomic.Int32
	scans := serializeScans(func(context.Context, *api.ScanFilter) error {
		calls.Add(1)
		return nil
	})
	scans.Drain() // nothing running: returns at once
	scans.Drain() // idempotent
	if err := scans.TryRun(context.Background()); !errors.Is(err, errShuttingDown) {
		t.Fatalf("TryRun after Drain = %v, want errShuttingDown", err)
	}
	if err := scans.TryRunFiltered(context.Background(), api.ScanFilter{}); !errors.Is(err, errShuttingDown) {
		t.Fatalf("TryRunFiltered after Drain = %v, want errShuttingDown", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := scans.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run after Drain = %v, want it to wait out its context", err)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("job ran %d times after Drain", n)
	}
	if !scans.Running() {
		t.Fatal("Drain must keep the cycle lock for good")
	}
}

// A trigger that won the lock in the instant shutdown began never runs its job.
func TestSerializedScans_LockWonDuringDrainSkipsJob(t *testing.T) {
	var calls atomic.Int32
	scans := serializeScans(func(context.Context, *api.ScanFilter) error {
		calls.Add(1)
		return nil
	})
	scans.sem <- struct{}{} // the trigger won the lock...
	scans.endLife()         // ...as shutdown began
	if err := scans.runHeld(context.Background(), nil); !errors.Is(err, errShuttingDown) {
		t.Fatalf("runHeld = %v, want errShuttingDown", err)
	}
	if calls.Load() != 0 {
		t.Fatal("job ran after shutdown began")
	}
	if scans.Running() {
		t.Fatal("runHeld must release the lock it was handed")
	}
}

// liveCtxRecorder records the events it is handed on a live context; on a
// cancelled one it fails, as every HTTP notifier does.
type liveCtxRecorder struct {
	mu     sync.Mutex
	events []notifier.Event
}

func (r *liveCtxRecorder) Name() string              { return "drain-recorder" }
func (r *liveCtxRecorder) MinLevel() types.RiskLevel { return types.RiskSafe }
func (r *liveCtxRecorder) Notify(ctx context.Context, e []notifier.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e...)
	return nil
}

// stopGateDocker blocks the first StopContainer until released, so a test can
// begin shutdown while an update is in flight.
type stopGateDocker struct {
	*stubUpdaterDocker
	once     sync.Once
	stopping chan struct{}
	release  chan struct{}
}

func (d *stopGateDocker) StopContainer(ctx context.Context, id string, t int) error {
	d.once.Do(func() {
		close(d.stopping)
		<-d.release
	})
	return d.stubUpdaterDocker.StopContainer(ctx, id, t)
}

// End to end through the real cycle and updater: shutdown during a manual
// cycle finishes the update that is stopping its container, starts none of
// the others, and Drain returns only after the update is done.
func TestSerializedScans_DrainFinishesInFlightUpdateAndStartsNoOther(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "id-s", Name: "sonarr", Image: "registry.example.com/acme/sonarr:4.0.10", ImageID: "sha256:ls", Labels: map[string]string{}},
			{ID: "id-r", Name: "radarr", Image: "registry.example.com/acme/radarr:5.1.0", ImageID: "sha256:lr", Labels: map[string]string{}},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:ls": {RepoDigests: []string{"registry.example.com/acme/sonarr@sha256:old1"}},
			"sha256:lr": {RepoDigests: []string{"registry.example.com/acme/radarr@sha256:old2"}},
		},
	}
	fr := &fakeRegistry{digests: map[string]string{
		"registry.example.com/acme/sonarr:4.0.10": "sha256:new1",
		"registry.example.com/acme/radarr:5.1.0":  "sha256:new2",
	}}
	pinAll(t, st, fd, fr)
	mk := func(id, name, img string) *docker.ContainerInspect {
		return &docker.ContainerInspect{
			ID: id, Name: "/" + name, Image: "sha256:old", ImageRef: img, Running: true,
			Config:          json.RawMessage(`{"Image":"` + img + `"}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{"n":{}}}`),
		}
	}
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"id-s": mk("id-s", "sonarr", "registry.example.com/acme/sonarr:4.0.10"),
			"id-r": mk("id-r", "radarr", "registry.example.com/acme/radarr:5.1.0"),
		},
	}
	gate := &stopGateDocker{stubUpdaterDocker: stub, stopping: make(chan struct{}), release: make(chan struct{})}
	upd := &updater.Updater{Docker: gate, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	cfg := config.Defaults()
	cfg.Snapshots.Backend = "none"
	cfg.Snapshots.AllowApplyWithoutBackend = true

	var applies map[string]applyOutcome
	rec := &liveCtxRecorder{}
	disp := notifier.NewDispatcher([]notifier.Notifier{rec}, nil, 0) // no per-call timeout: the cycle must bound it
	digest := notifier.NewDigestBuffer()
	scans := serializeScans(func(ctx context.Context, only *api.ScanFilter) error {
		res, err := runScanCycle(ctx, scanCycleConfig{
			Scanner:      &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg},
			Store:        st,
			Updater:      upd,
			Dispatcher:   disp,
			DigestBuffer: digest, // the scheduler that flushes it is gone at shutdown
			Apply:        true,
			Gate:         scanGate(),
			Now:          time.Now,
		})
		applies = res.Applies
		return err
	})
	cycleDone := make(chan error, 1)
	go func() { cycleDone <- scans.TryRun(context.Background()) }()
	select {
	case <-gate.stopping:
	case <-time.After(5 * time.Second):
		t.Fatal("the first update never reached its stop")
	}

	drained := make(chan struct{})
	go func() { scans.Drain(); close(drained) }()
	select {
	case <-drained:
		t.Fatal("Drain returned while an update was stopping its container")
	case <-time.After(100 * time.Millisecond):
	}
	close(gate.release)
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("Drain did not return after the in-flight update finished")
	}
	<-cycleDone

	if n := atomic.LoadInt32(&stub.stops); n != 1 {
		t.Fatalf("stops = %d, want 1: shutdown must not start the second update", n)
	}
	if n := atomic.LoadInt32(&stub.creates); n != 1 {
		t.Fatalf("creates = %d, want 1: the in-flight update must be finished, not abandoned", n)
	}
	applied := 0
	for _, a := range applies {
		if a.Success && a.Outcome == updater.OutcomeApplied {
			applied++
		}
	}
	if applied != 1 {
		t.Fatalf("applied updates = %d, want exactly the in-flight one; applies %+v", applied, applies)
	}
	// The outcome of the update finished during the drain is still notified:
	// its journal entry is gone, so startup recovery would not report it.
	rec.mu.Lock()
	defer rec.mu.Unlock()
	notified := false
	for _, e := range rec.events {
		switch e.Action {
		case types.ActionAutoUpdated:
			notified = true
		case types.ActionFailed, types.ActionStackSkipped, types.ActionRolledBack:
			// The update shutdown kept from starting is not a failure.
			t.Errorf("false alarm for %s on shutdown: %s %q", e.Container, e.Action, e.Rationale)
		}
	}
	if !notified {
		t.Fatalf("the update finished during the drain was not notified (digest queued %d); events %+v", digest.Len(), rec.events)
	}
	if digest.Len() != 0 {
		t.Fatalf("a cancelled cycle buffered %d events for a digest flush that will not come", digest.Len())
	}
	recs, err := st.FailedAppliesForContainer("id-r", "radarr")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("shutdown recorded failure memory %+v for an update it did not start", recs)
	}
}

// cancelOnNotify cancels the cycle's context from inside its first send, the
// way a SIGTERM arriving during a slow webhook does, and records whether its
// own context survived.
type cancelOnNotify struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	alive  []bool
	acts   []types.UpdateAction
}

func (c *cancelOnNotify) Name() string              { return "cancel-on-notify" }
func (c *cancelOnNotify) MinLevel() types.RiskLevel { return types.RiskSafe }
func (c *cancelOnNotify) Notify(ctx context.Context, e []notifier.Event) error {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alive = append(c.alive, ctx.Err() == nil)
	for _, ev := range e {
		c.acts = append(c.acts, ev.Action)
	}
	return ctx.Err()
}

// The outcome send of a cycle that attempted an update does not ride on the
// cycle's context: a shutdown that lands mid-send must not cut it off.
func TestRunScanCycle_OutcomeSendSurvivesCancelDuringDispatch(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	fd := &fakeDocker{
		containers: []docker.Container{{ID: "id-s", Name: "sonarr", Image: "registry.example.com/acme/sonarr:4.0.10", ImageID: "sha256:ls", Labels: map[string]string{}}},
		images:     map[string]*docker.ImageInspect{"sha256:ls": {RepoDigests: []string{"registry.example.com/acme/sonarr@sha256:old1"}}},
	}
	fr := &fakeRegistry{digests: map[string]string{"registry.example.com/acme/sonarr:4.0.10": "sha256:new1"}}
	pinAll(t, st, fd, fr)
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{"id-s": {
			ID: "id-s", Name: "/sonarr", Image: "sha256:old", ImageRef: "registry.example.com/acme/sonarr:4.0.10", Running: true,
			Config:          json.RawMessage(`{"Image":"registry.example.com/acme/sonarr:4.0.10"}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{"n":{}}}`),
		}},
	}
	upd := &updater.Updater{Docker: stub, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	cfg := config.Defaults()
	cfg.Snapshots.Backend = "none"
	cfg.Snapshots.AllowApplyWithoutBackend = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := &cancelOnNotify{cancel: cancel}
	_, err := runScanCycle(ctx, scanCycleConfig{
		Scanner:    &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg},
		Store:      st,
		Updater:    upd,
		Dispatcher: notifier.NewDispatcher([]notifier.Notifier{n}, nil, 0),
		Apply:      true,
		Gate:       scanGate(),
		Now:        time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.alive) != 1 || !n.alive[0] {
		t.Fatalf("outcome send contexts alive = %v, want one live send", n.alive)
	}
	if len(n.acts) != 1 || n.acts[0] != types.ActionAutoUpdated {
		t.Fatalf("sent actions = %v, want the auto-updated outcome", n.acts)
	}
}

// blockingListDocker blocks the first ListContainers (ignoring its context,
// as an update past its stop does) until released, and records that context.
type blockingListDocker struct {
	runTestDocker
	listing  chan struct{}
	release  chan struct{}
	once     sync.Once
	cycleCtx atomic.Value // context.Context
}

func (d *blockingListDocker) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	d.once.Do(func() {
		d.cycleCtx.Store(ctx)
		close(d.listing)
		<-d.release
	})
	return d.runTestDocker.ListContainers(ctx, all)
}

// The daemon does not exit while a cycle started from the API is in flight,
// and that cycle sees the shutdown. Before the drain, `run` returned as soon
// as the scheduler and HTTP server stopped, cutting the cycle off.
func TestRun_ShutdownWaitsForAPITriggeredCycle(t *testing.T) {
	dataDir := t.TempDir()
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	dk := &blockingListDocker{listing: make(chan struct{}), release: make(chan struct{})}
	reg := &runTestRegistry{digestForTag: map[string]string{}}
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- cmdRunWith([]string{"--listen", addr, "--data-dir", dataDir, "--scan-interval", "1h", "--no-initial-scan", "--no-fetch-notes"},
			&stdout, &stderr, runDeps{Docker: dk, Registry: reg, Store: st, Ctx: ctx})
	}()
	waitForReady(t, addr)

	resp, err := http.Post("http://"+addr+"/api/v1/scans", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/v1/scans = %d, want 202", resp.StatusCode)
	}
	select {
	case <-dk.listing:
	case <-time.After(5 * time.Second):
		close(dk.release)
		t.Fatal("the API-triggered cycle never started")
	}

	cancel()
	select {
	case err := <-done:
		close(dk.release)
		t.Fatalf("run returned (%v) while the API-triggered cycle was in flight", err)
	case <-time.After(300 * time.Millisecond):
	}
	if c, _ := dk.cycleCtx.Load().(context.Context); c == nil || c.Err() == nil {
		close(dk.release)
		t.Fatal("shutdown did not cancel the API-triggered cycle's context")
	}
	close(dk.release)
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not exit after the cycle finished")
	}
}

// A server that cannot start brings the daemon down with its error, even
// with nothing else running to cancel the shutdown drain.
func TestRun_ServerStartFailureExits(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- cmdRunWith([]string{"--listen", l.Addr().String(), "--no-docker"}, &stdout, &stderr, runDeps{Ctx: ctx})
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "run: server") {
			t.Fatalf("run = %v, want the server's listen error", err)
		}
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		t.Fatal("run kept running after its HTTP server failed to start")
	}
}

// pullGateDocker blocks the first PullImage until its context ends, the way a
// real pull is cut off by a shutdown.
type pullGateDocker struct {
	*stubUpdaterDocker
	once    sync.Once
	pulling chan struct{}
}

func (d *pullGateDocker) PullImage(ctx context.Context, ref string) error {
	var err error
	d.once.Do(func() {
		close(d.pulling)
		<-ctx.Done()
		err = fmt.Errorf("pull %s: %w", ref, ctx.Err())
	})
	if err != nil {
		return err
	}
	return d.stubUpdaterDocker.PullImage(ctx, ref)
}

// ctxBlockVulns waits for its context to end on its first call, the way a
// vulnerability lookup is cut off by a shutdown.
type ctxBlockVulns struct {
	once    sync.Once
	calling chan struct{}
}

func (v *ctxBlockVulns) Vulns(ctx context.Context, _ string) ([]cve.Vuln, error) {
	var err error
	v.once.Do(func() {
		close(v.calling)
		<-ctx.Done()
		err = ctx.Err()
	})
	return nil, err
}

func blockingGate(v *ctxBlockVulns) *verify.Gate {
	g := scanGate()
	g.Vulns = v
	return g
}

// beforeStopFixture is two pinned SAFE updates in one compose project, run
// through the real cycle and updater.
type beforeStopFixture struct {
	st      *store.Store
	stub    *stubUpdaterDocker
	rec     *liveCtxRecorder
	applies map[string]applyOutcome
	job     func(ctx context.Context, _ *api.ScanFilter) error
}

func newBeforeStopFixture(t *testing.T, docker4upd func(*stubUpdaterDocker) updater.DockerClient, phase1Gate, updaterVerify *verify.Gate, tweak ...func(*config.Config, *updater.Updater)) *beforeStopFixture {
	t.Helper()
	st, _ := store.Open(t.TempDir())
	project := map[string]string{"com.docker.compose.project": "media"}
	fd := &fakeDocker{
		containers: []docker.Container{
			{ID: "id-s", Name: "sonarr", Image: "registry.example.com/acme/sonarr:4.0.10", ImageID: "sha256:ls", Labels: project},
			{ID: "id-r", Name: "radarr", Image: "registry.example.com/acme/radarr:5.1.0", ImageID: "sha256:lr", Labels: project},
		},
		images: map[string]*docker.ImageInspect{
			"sha256:ls": {RepoDigests: []string{"registry.example.com/acme/sonarr@sha256:old1"}},
			"sha256:lr": {RepoDigests: []string{"registry.example.com/acme/radarr@sha256:old2"}},
		},
	}
	// Well-formed digests: the updater's verify-before-pull refuses a
	// target that is not digest-pinned before it evaluates anything.
	fr := &fakeRegistry{digests: map[string]string{
		"registry.example.com/acme/sonarr:4.0.10": "sha256:" + strings.Repeat("1", 64),
		"registry.example.com/acme/radarr:5.1.0":  "sha256:" + strings.Repeat("2", 64),
	}}
	pinAll(t, st, fd, fr)
	mk := func(id, name, img string) *docker.ContainerInspect {
		return &docker.ContainerInspect{
			ID: id, Name: "/" + name, Image: "sha256:old", ImageRef: img, Running: true,
			Config:          json.RawMessage(`{"Image":"` + img + `","Labels":{"com.docker.compose.project":"media"}}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{"n":{}}}`),
		}
	}
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{
			"id-s": mk("id-s", "sonarr", "registry.example.com/acme/sonarr:4.0.10"),
			"id-r": mk("id-r", "radarr", "registry.example.com/acme/radarr:5.1.0"),
		},
	}
	var dc updater.DockerClient = stub
	if docker4upd != nil {
		dc = docker4upd(stub)
	}
	upd := &updater.Updater{Docker: dc, HealthTimeout: 100 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	if updaterVerify != nil {
		upd.Verify = updaterVerify
	}
	cfg := config.Defaults()
	cfg.Snapshots.Backend = "none"
	cfg.Snapshots.AllowApplyWithoutBackend = true
	for _, tw := range tweak {
		tw(cfg, upd)
	}
	f := &beforeStopFixture{st: st, stub: stub, rec: &liveCtxRecorder{}}
	disp := notifier.NewDispatcher([]notifier.Notifier{f.rec}, nil, 0)
	gate := phase1Gate
	f.job = func(ctx context.Context, _ *api.ScanFilter) error {
		res, err := runScanCycle(ctx, scanCycleConfig{
			Scanner:    &scanner.Scanner{Docker: fd, Registry: fr, Classifier: classifier.New(classifier.DefaultConfig()), Config: cfg},
			Store:      st,
			Updater:    upd,
			Dispatcher: disp,
			DedupTTL:   24 * time.Hour,
			Apply:      true,
			Gate:       gate,
			Now:        time.Now,
		})
		f.applies = res.Applies
		gate = scanGate() // the restarted daemon's gate answers at once
		upd.Verify = nil
		return err
	}
	return f
}

// drainAt runs a manual cycle, drains once reached fires, and checks that
// shutdown before any container was touched left no trace: no stop, no
// notification, no failure memory, no remembered stack hold, every update
// not started. Then the next start applies both and reports both.
func (f *beforeStopFixture) drainAt(t *testing.T, reached <-chan struct{}) {
	t.Helper()
	scans := serializeScans(f.job)
	cycleDone := make(chan error, 1)
	go func() { cycleDone <- scans.TryRun(context.Background()) }()
	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		t.Fatal("the cycle never reached the point under test")
	}
	scans.Drain()
	<-cycleDone

	if n := atomic.LoadInt32(&f.stub.stops); n != 0 {
		t.Fatalf("stops = %d, want 0", n)
	}
	for name, oc := range f.applies {
		if !oc.NotStarted {
			t.Errorf("%s: outcome %+v, want NotStarted", name, oc)
		}
	}
	f.rec.mu.Lock()
	if len(f.rec.events) != 0 {
		t.Errorf("shutdown before any change notified %+v, want nothing", f.rec.events)
	}
	f.rec.events = nil
	f.rec.mu.Unlock()
	for _, id := range [][2]string{{"id-s", "sonarr"}, {"id-r", "radarr"}} {
		if recs, err := f.st.FailedAppliesForContainer(id[0], id[1]); err != nil || len(recs) != 0 {
			t.Fatalf("failure memory for %s = %+v (%v), want none", id[1], recs, err)
		}
		if holds, err := f.st.StackHoldsForContainer(id[0], id[1], "media"); err != nil || len(holds) != 0 {
			t.Fatalf("stack holds for %s = %+v (%v), want none", id[1], holds, err)
		}
	}

	if err := serializeScans(f.job).TryRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.rec.mu.Lock()
	defer f.rec.mu.Unlock()
	updated := map[string]bool{}
	for _, e := range f.rec.events {
		if e.Action == types.ActionAutoUpdated {
			updated[e.Container] = true
		} else {
			t.Errorf("unexpected event after restart: %s %s", e.Container, e.Action)
		}
	}
	if !updated["sonarr"] || !updated["radarr"] {
		t.Fatalf("auto-updated notices after restart = %v, want both", updated)
	}
}

// Shutdown mid-pull is not a failure (and does not stack-skip the peer).
func TestSerializedScans_DrainDuringPullIsNotAFailure(t *testing.T) {
	pulling := make(chan struct{})
	f := newBeforeStopFixture(t, func(s *stubUpdaterDocker) updater.DockerClient {
		return &pullGateDocker{stubUpdaterDocker: s, pulling: pulling}
	}, scanGate(), nil)
	f.drainAt(t, pulling)
}

// Shutdown during the updater's verify-before-pull: the cancelled lookup
// reads as a block, which is no verdict and must not become a hold.
func TestSerializedScans_DrainDuringVerifyBeforePullIsNotAHold(t *testing.T) {
	v := &ctxBlockVulns{calling: make(chan struct{})}
	f := newBeforeStopFixture(t, nil, scanGate(), blockingGate(v))
	f.drainAt(t, v.calling)
}

// A pre-update hook is configured but shutdown lands before it runs (here in
// verify-before-pull): still not started, with no "hook may have run" alarm.
func TestSerializedScans_DrainBeforeHookRanIsNotStarted(t *testing.T) {
	v := &ctxBlockVulns{calling: make(chan struct{})}
	hook := &gateHook{}
	f := newBeforeStopFixture(t, nil, scanGate(), blockingGate(v), withRadarrHook(hook))
	f.drainAt(t, v.calling)
	if n := hook.calls.Load(); n != 1 {
		t.Fatalf("hook calls = %d, want 1 (only on the restart cycle)", n)
	}
}

// gateHook is a pre-update hook. With reached set, its first run signals,
// waits for the cycle to be cancelled and fails as a killed exec does (not
// wrapping the context's error); every other run succeeds.
type gateHook struct {
	calls   atomic.Int32
	reached chan struct{}
}

func (h *gateHook) Run(ctx context.Context, _ string, _ hooks.Context, _ time.Duration) ([]byte, error) {
	if h.calls.Add(1) == 1 && h.reached != nil {
		close(h.reached)
		<-ctx.Done()
		return nil, errors.New("hook /hooks/pre.sh failed: signal: killed")
	}
	return nil, nil
}

func withRadarrHook(h hooks.Runner) func(*config.Config, *updater.Updater) {
	return func(cfg *config.Config, upd *updater.Updater) {
		cfg.Overrides.Containers = map[string]config.Override{"radarr": {PreUpdateHook: "/hooks/pre.sh"}}
		upd.Hooks = h
	}
}

// Shutdown while the pre-update hook runs: the hook's side effects stay and
// no rollback hook follows, so it is reported, once, as an interruption. It
// is no verdict on the image (no failure memory, no hold) and is not marked
// sent: the next cycle applies it and its "Auto-updated" notice goes out.
func TestSerializedScans_DrainDuringPreUpdateHookIsReportedOnce(t *testing.T) {
	hook := &gateHook{reached: make(chan struct{})}
	f := newBeforeStopFixture(t, nil, scanGate(), nil, withRadarrHook(hook))
	scans := serializeScans(f.job)
	cycleDone := make(chan error, 1)
	go func() { cycleDone <- scans.TryRun(context.Background()) }()
	select {
	case <-hook.reached:
	case <-time.After(5 * time.Second):
		t.Fatal("the pre-update hook never ran")
	}
	scans.Drain()
	<-cycleDone

	if n := atomic.LoadInt32(&f.stub.stops); n != 0 {
		t.Fatalf("stops = %d, want 0", n)
	}
	if oc := f.applies["radarr"]; !oc.Interrupted || oc.Blocked || oc.NotStarted {
		t.Fatalf("radarr outcome %+v, want Interrupted", oc)
	}
	if oc := f.applies["sonarr"]; !oc.NotStarted {
		t.Fatalf("sonarr outcome %+v, want NotStarted", oc)
	}
	f.rec.mu.Lock()
	if len(f.rec.events) != 1 || f.rec.events[0].Container != "radarr" || f.rec.events[0].Action != types.ActionFailed ||
		!strings.Contains(f.rec.events[0].Rationale, "after the pre-update hook ran") {
		t.Fatalf("events %+v, want one interruption alarm for radarr", f.rec.events)
	}
	f.rec.events = nil
	f.rec.mu.Unlock()
	for _, id := range [][2]string{{"id-s", "sonarr"}, {"id-r", "radarr"}} {
		if recs, err := f.st.FailedAppliesForContainer(id[0], id[1]); err != nil || len(recs) != 0 {
			t.Fatalf("failure memory for %s = %+v (%v), want none", id[1], recs, err)
		}
		if holds, err := f.st.StackHoldsForContainer(id[0], id[1], "media"); err != nil || len(holds) != 0 {
			t.Fatalf("stack holds for %s = %+v (%v), want none", id[1], holds, err)
		}
	}

	if err := serializeScans(f.job).TryRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.rec.mu.Lock()
	defer f.rec.mu.Unlock()
	updated := map[string]bool{}
	for _, e := range f.rec.events {
		if e.Action == types.ActionAutoUpdated {
			updated[e.Container] = true
		} else {
			t.Errorf("unexpected event after restart: %s %s", e.Container, e.Action)
		}
	}
	if !updated["sonarr"] || !updated["radarr"] {
		t.Fatalf("auto-updated notices after restart = %v, want both", updated)
	}
}

// Shutdown during the cycle's own trust gate, before any update starts.
func TestSerializedScans_DrainDuringTrustGateIsNotAHold(t *testing.T) {
	v := &ctxBlockVulns{calling: make(chan struct{})}
	f := newBeforeStopFixture(t, nil, blockingGate(v), nil)
	f.drainAt(t, v.calling)
}

// killedHook is a pre-update hook killed by the shutdown: like a real exec,
// its error does not wrap the context's.
type killedHook struct {
	calls    atomic.Int32
	shutdown context.CancelFunc
}

func (h *killedHook) Run(ctx context.Context, _ string, _ hooks.Context, _ time.Duration) ([]byte, error) {
	h.calls.Add(1)
	h.shutdown() // SIGTERM arrives while the hook runs
	<-ctx.Done()
	return nil, errors.New("hook /hooks/pre.sh failed: signal: killed")
}

// A cycle cancelled while the pre-update hook ran is reported (the hook's
// side effects stay and no rollback hook runs), as an interruption: never a
// hold, never failure memory that would need a human to re-approve.
func TestApplyOne_InterruptedAfterPreUpdateHookIsReportedNotRemembered(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	stub := &stubUpdaterDocker{
		startupHealth: docker.HealthHealthy,
		containers: map[string]*docker.ContainerInspect{"id-s": {
			ID: "id-s", Name: "/sonarr", Image: "sha256:old", ImageRef: "registry.example.com/acme/sonarr:4.0.10", Running: true,
			Config:          json.RawMessage(`{"Image":"registry.example.com/acme/sonarr:4.0.10"}`),
			HostConfig:      json.RawMessage(`{}`),
			NetworkSettings: json.RawMessage(`{"Networks":{"n":{}}}`),
		}},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hook := &killedHook{shutdown: cancel}
	upd := &updater.Updater{Docker: stub, Hooks: hook}
	r := scanner.Result{
		Container:      docker.Container{ID: "id-s", Name: "sonarr", Image: "registry.example.com/acme/sonarr:4.0.10"},
		RegistryDigest: "sha256:new1",
		Assessment:     &types.RiskAssessment{Level: types.RiskSafe},
	}
	r.Reference, _ = registry.Parse("registry.example.com/acme/sonarr:4.0.10")
	rec := applyRecorder{st: st, logger: slog.Default()}
	oc := applyOne(ctx, r, upd, rec, updater.ApplyOptions{PreUpdateHook: "/hooks/pre.sh"})
	if hook.calls.Load() != 1 {
		t.Fatalf("hook calls = %d, want 1", hook.calls.Load())
	}
	if oc.NotStarted || oc.Blocked || oc.Success || oc.Err == nil || !strings.Contains(oc.Err.Error(), "after the pre-update hook ran") {
		t.Fatalf("outcome %+v, want a reported interruption naming the hook", oc)
	}
	if recs, err := st.FailedAppliesForContainer("id-s", "sonarr"); err != nil || len(recs) != 0 {
		t.Fatalf("failure memory = %+v (%v), want none", recs, err)
	}
}

// A cycle that attempted an update sends on a detached context: no deadline
// of its own while the cycle lives, and it outlives the cycle's cancel (the
// budget then starts; it is not cut off at once).
func TestOutcomeDispatchContext_DetachedWithoutDeadlineWhileCycleLives(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	applies := map[string]applyOutcome{"sonarr": {Success: true, Outcome: updater.OutcomeApplied}}
	dctx, done := outcomeDispatchContext(ctx, applies)
	if _, ok := dctx.Deadline(); ok {
		t.Fatal("a live cycle's outcome send must not get a deadline of its own")
	}
	cancel()
	time.Sleep(20 * time.Millisecond)
	if dctx.Err() != nil {
		t.Fatal("the outcome send was cut off by the cycle's cancel")
	}
	done()
	if dctx.Err() == nil {
		t.Fatal("the send context must end when the send is done")
	}

	// Nothing attempted and the cycle alive: the cycle's own context.
	live, stop := context.WithCancel(context.Background())
	defer stop()
	if got, _ := outcomeDispatchContext(live, map[string]applyOutcome{"radarr": {NotStarted: true}}); got != live {
		t.Fatal("a cycle that attempted nothing must send on its own context")
	}
}
