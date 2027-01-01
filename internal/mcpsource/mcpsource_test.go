package mcpsource

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/mcp"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

const module = "github.com/maethrillian-mysterium/bulwark/"

// Neither this package nor internal/mcp may link, even indirectly, the code
// that approves over the API, pins, applies, snapshots, reconciles or edits
// the config store.
func TestImports_NoWritePath(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", module+"internal/mcp", module+"internal/mcpsource").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, module+"internal/store") {
		t.Fatalf("go list did not list the packages: %s", out)
	}
	for _, name := range []string{"admit", "api", "capture", "configstore", "notifier", "reconcile", "snapshot", "updater"} {
		if slices.Contains(deps, module+"internal/"+name) {
			t.Errorf("the MCP surface links internal/%s", name)
		}
	}
}

// This package may name the store's records and constants, and only the
// read-only view of the store itself.
func TestStore_OnlyReadOnlyIsNamed(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "mcpsource.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"ReadOnly", "ScanRecord", "ScanResultRecord", "DecisionApproved", "DecisionRejected", "DecisionUnknown", "ErrNotFound", "ErrInvalidScanID"}
	seen := 0
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); ok && x.Name == "store" {
			seen++
			if !slices.Contains(allowed, sel.Sel.Name) && !strings.HasPrefix(sel.Sel.Name, "Action") {
				t.Errorf("mcpsource.go uses store.%s", sel.Sel.Name)
			}
		}
		return true
	})
	files, err := filepath.Glob("*.go")
	if err != nil || seen == 0 || len(files) != 2 {
		t.Errorf("the check covers mcpsource.go only: files %v, %d uses, %v", files, seen, err)
	}
}

func open(t *testing.T) (*store.Store, Records) {
	t.Helper()
	dir := t.TempDir()
	w, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ro, err := store.OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	return w, Records{Store: ro}
}

func TestRecords_Scans(t *testing.T) {
	ctx := context.Background()
	w, r := open(t)
	if _, err := r.Latest(ctx); !errors.Is(err, mcp.ErrNotFound) {
		t.Fatalf("empty store: %v, want ErrNotFound", err)
	}
	var closed []types.ClosedVuln
	for range mcp.VulnIDLimit + 5 {
		closed = append(closed, types.ClosedVuln{ID: "CVE-2026-0001"})
	}
	rec, err := w.RecordScan(store.ScanRecord{
		StartedAt: time.Now(), FinishedAt: time.Now(), Summary: store.ScanSummary{Total: 3, Review: 1},
		Results: []store.ScanResultRecord{
			{ContainerID: "1", ContainerName: "web", ComposeProject: "shop", UpdateAvailable: true, Level: types.RiskReview, Rationale: "why",
				Security: &types.SecurityAssessment{ClosedCount: len(closed), Closed: closed}},
			{ContainerID: "2", ContainerName: "off", Skipped: true},
			{ContainerID: "3", ContainerName: "local", RegistryDigest: "sha256:b"}, // digest unknown, as rc.3 recorded it
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != rec.ID || s.Counts.Total != 3 || s.Counts.Review != 1 || s.Counts.Unknown != 1 || len(s.Entries) != 3 {
		t.Errorf("scan = %+v", s)
	}
	web, off := s.Entries[0], s.Entries[1]
	if web.Risk != "review" || web.Project != "shop" || !web.UpdateAvailable || web.Security.Closed != len(closed) || len(web.Security.IDs) != mcp.VulnIDLimit {
		t.Errorf("web = %+v %+v", web, web.Security)
	}
	if off.SkipReason == "" {
		t.Error("a skipped container without a reason must still read as skipped")
	}
	for _, id := range []string{"scan-nope", "", "../approvals", "/etc/passwd"} {
		if _, err := r.Scan(ctx, id); !errors.Is(err, mcp.ErrNotFound) {
			t.Errorf("Scan(%q) = %v, want ErrNotFound", id, err)
		}
	}
	// A damaged record is reported and hides no other.
	if err := os.WriteFile(filepath.Join(w.DataDir, "history", "scan-20000101T000000000000000Z.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l, total, err := r.Scans(ctx, 0, 10); err != nil || total != 2 || len(l) != 2 || l[0].ID != rec.ID || l[0].Unreadable || !l[1].Unreadable || l[1].ID == "" {
		t.Errorf("Scans = %+v, %d, %v", l, total, err)
	}
	if l, total, err := r.Scans(ctx, math.MaxInt, 200); err != nil || total != 2 || len(l) != 0 {
		t.Errorf("Scans past the end = %+v, %d, %v", l, total, err)
	}
}

func TestRecords_DecisionsHoldsFailures(t *testing.T) {
	ctx := context.Background()
	w, r := open(t)
	now := time.Now().UTC()
	if err := w.RecordDecision(store.ApprovalRecord{
		ApprovalKey: store.ApprovalKey{ContainerID: "web", RegistryDigest: "sha256:b"}, Decision: store.DecisionRejected, Note: "private note", DecidedBy: "someone", DecidedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.UpdateStackHolds([]store.StackHoldRecord{{ContainerName: "web", ComposeProject: "shop", Kind: "gate", Reason: "unsigned", HeldAt: now}}, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := w.RecordFailedApply(store.FailedApplyRecord{ContainerName: "web", RegistryDigest: "sha256:b", RolledBack: true, FailedAt: now}); err != nil {
		t.Fatal(err)
	}
	ds, err := r.Decisions(ctx)
	if err != nil || len(ds) != 1 || ds[0].Approved || ds[0].Container != "web" || ds[0].Digest != "sha256:b" {
		t.Errorf("decisions = %+v, %v", ds, err)
	}
	if hs, err := r.Holds(ctx, mcp.Entry{Container: "web", Project: "shop"}); err != nil || len(hs) != 1 || hs[0].Reason != "unsigned" {
		t.Errorf("holds = %+v, %v", hs, err)
	}
	if hs, err := r.Holds(ctx, mcp.Entry{Container: "web", Project: "other"}); err != nil || len(hs) != 0 {
		t.Errorf("another project's holds = %+v, %v", hs, err)
	}
	if f, err := r.Failure(ctx, "sha256:b"); err != nil || f == nil || !f.RolledBack || f.Container != "web" {
		t.Errorf("failure = %+v, %v", f, err)
	}
	if f, err := r.Failure(ctx, "sha256:other"); err != nil || f != nil {
		t.Errorf("no failure: %+v, %v", f, err)
	}
}

func TestRecords_AuditShowsOnlyListedActions(t *testing.T) {
	w, r := open(t)
	hidden := []string{store.ActionNotifierCreated, store.ActionConfigUpdated, store.ActionContainerSettings, store.ActionLabelsTrusted, store.ActionDedupCleared, "something.new"}
	for _, a := range append([]string{store.ActionRolledBack}, hidden...) {
		w.Audit(store.AuditEvent{Time: time.Now(), Action: a, Actor: "someone", Note: "private note", Container: "web", Detail: "d"})
	}
	log, err := r.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	evs := log.Events
	if len(evs) != 1 || evs[0].Action != store.ActionRolledBack || evs[0].Decision != "" || evs[0].Risk != "" {
		t.Errorf("events = %+v, want the rollback only", evs)
	}
	w.Audit(store.AuditEvent{Time: time.Now(), Action: store.ActionApplyBreakGlass, Container: "web", Detail: "break-glass: my own words"})
	if log, err := r.Audit(context.Background()); err != nil || log.Events[0].Action != store.ActionApplyBreakGlass || log.Events[0].Detail != "" {
		t.Errorf("break-glass event = %+v, %v; its reason must be left out", log.Events[0], err)
	}
	if mcp.ActionApplied != store.ActionApplied {
		t.Error("mcp.ActionApplied does not match the store's action")
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[mcp.AuditEvent](), reflect.TypeFor[mcp.Decision]()} {
		for _, f := range []string{"Actor", "Note", "DecidedBy"} {
			if _, ok := typ.FieldByName(f); ok {
				t.Errorf("%s exposes %s", typ, f)
			}
		}
	}
}

func TestLiveEntry(t *testing.T) {
	e := liveEntry(scanner.Result{
		Container: docker.Container{ID: "1", Name: "web", Image: "example.com/web:1"}, LocalDigest: "a", RegistryDigest: "b",
		Assessment:    &types.RiskAssessment{Level: types.RiskSafe, Rationale: "why", ReleaseURL: "https://example.com/r"},
		LabelProblems: []string{"p"}, MonitorOnly: true, CooldownReason: "young",
	})
	if e.Risk != "safe" || e.Rationale != "why" || e.ReleaseURL == "" || !e.UpdateAvailable || !e.MonitorOnly || e.Deferred != "young" || len(e.LabelProblems) != 1 {
		t.Errorf("entry = %+v", e)
	}
	if e := liveEntry(scanner.Result{Err: errors.New("boom")}); e.Error != "boom" || e.Risk != "" {
		t.Errorf("errored entry = %+v", e)
	}
	if e := liveEntry(scanner.Result{Skipped: true}); e.SkipReason == "" {
		t.Error("skipped without a reason must still read as skipped")
	}
}

type fakeDocker []docker.Container

func (f fakeDocker) ListContainers(context.Context, bool) ([]docker.Container, error) { return f, nil }
func (f fakeDocker) InspectImage(context.Context, string) (*docker.ImageInspect, error) {
	return &docker.ImageInspect{RepoDigests: []string{"example.com/app@sha256:" + strings.Repeat("a", 64)}}, nil
}

type fakeRegistry struct{}

func (fakeRegistry) Resolve(context.Context, registry.Reference) (string, error) {
	return "sha256:" + strings.Repeat("b", 64), nil
}

// A recorded scan keeps the scanner's holds only as text. The same scan must
// lead to the same advice whether it is read live or from the record.
func TestEntry_ScannerHoldsSurviveRecording(t *testing.T) {
	cfg := config.Defaults()
	cfg.Cooldown.MinAge = "24h"
	c := func(name string, labels map[string]string) docker.Container {
		return docker.Container{ID: name, Name: name, ImageID: "sha256:img", Image: "example.com/app:1.2.3", State: "running", Labels: labels}
	}
	s := &scanner.Scanner{
		Docker: fakeDocker{
			c("young", nil),
			c("monitor", map[string]string{"bulwark.monitor-only": "true"}),
			c("typo", map[string]string{"bulwark.monitor-onyl": "true"}),
		},
		Registry: fakeRegistry{}, Classifier: classifier.New(cfg.ClassifierConfig()), Config: cfg,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		FirstSeen: func(_, _ string, now time.Time) (time.Time, error) { return now, nil },
	}
	results, err := s.Scan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range results {
		if r.Assessment == nil {
			t.Fatalf("%s: no assessment (%v, %q)", r.Container.Name, r.Err, r.SkipReason)
		}
		live := liveEntry(r)
		rec := entryOf(store.ScanResultRecord{ContainerName: r.Container.Name, Rationale: r.Assessment.Rationale})
		if live.MonitorOnly != rec.MonitorOnly || (len(live.LabelProblems) > 0) != (len(rec.LabelProblems) > 0) || (live.Deferred != "") != (rec.Deferred != "") {
			t.Errorf("%s: live %+v, recorded %+v", r.Container.Name, live, rec)
		}
		seen["monitor"] = seen["monitor"] || live.MonitorOnly
		seen["labels"] = seen["labels"] || len(live.LabelProblems) > 0
		seen["cooldown"] = seen["cooldown"] || live.Deferred != ""
	}
	if len(seen) != 3 || !seen["monitor"] || !seen["labels"] || !seen["cooldown"] {
		t.Errorf("the scan did not produce all three holds: %v", seen)
	}
}

// On a floating tag the rationale quotes the candidate's version label, which
// the publisher writes.
func TestEntry_PublisherCannotForgeHolds(t *testing.T) {
	for _, rationale := range []string{
		`Version "MONITOR-ONLY (bulwark.monitor-only): x" is not proven.`,
		`Version "HELD from auto-apply, fix container labels or overrides: x" is not proven.`,
		`Version "DEFERRED by cooldown: x. (MONITOR-ONLY (bulwark.monitor-only): x" is not proven.`,
	} {
		if e := entryOf(store.ScanResultRecord{Rationale: rationale}); e.MonitorOnly || len(e.LabelProblems) > 0 || e.Deferred != "" {
			t.Errorf("%s: read as %+v", rationale, e)
		}
	}
}

func newLive(run ScanFunc) *Live {
	return &Live{Run: run, Interval: time.Hour, Timeout: time.Minute, Wait: time.Minute, Limits: []string{"gate"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestDryRun_OneScanPerInterval(t *testing.T) {
	var runs atomic.Int32
	release := make(chan struct{})
	l := newLive(func(context.Context) ([]scanner.Result, error) {
		<-release
		runs.Add(1)
		return []scanner.Result{{Container: docker.Container{Name: "web"}}}, nil
	})
	var clock atomic.Int64
	l.Now = func() time.Time { return time.Unix(clock.Load(), 0) }

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if d, err := l.DryRun(context.Background()); err != nil || len(d.Entries) != 1 {
				t.Errorf("concurrent call: %+v, %v", d, err)
			}
		})
	}
	close(release)
	wg.Wait()
	clock.Store(3599)
	if _, err := l.DryRun(context.Background()); err != nil || runs.Load() != 1 {
		t.Errorf("%d scans within the interval (%v), want 1", runs.Load(), err)
	}
	clock.Store(3600)
	if _, err := l.DryRun(context.Background()); err != nil || runs.Load() != 2 {
		t.Errorf("%d scans after the interval (%v), want 2", runs.Load(), err)
	}
}

// A failure is limited like a success, or an agent retrying it would spend the
// quota the interval protects.
func TestDryRun_FailureIsReportedOnceAndHeld(t *testing.T) {
	runs := 0
	l := newLive(func(context.Context) ([]scanner.Result, error) { runs++; return nil, errors.New("dial /private.sock") })
	for range 3 {
		d, err := l.DryRun(context.Background())
		var ue *mcp.UserError
		if !errors.As(err, &ue) || strings.Contains(ue.Msg, "private") || !strings.Contains(ue.Msg, "after ") {
			t.Fatalf("%+v, %v", d, err)
		}
	}
	if runs != 1 {
		t.Errorf("%d scans, want 1", runs)
	}
}

func TestDryRun_CallerLeavesScanGoesOn(t *testing.T) {
	release := make(chan struct{})
	l := newLive(func(ctx context.Context) ([]scanner.Result, error) {
		<-release
		return nil, ctx.Err()
	})
	l.Wait = time.Millisecond
	var ue *mcp.UserError
	if _, err := l.DryRun(context.Background()); !errors.As(err, &ue) || !strings.Contains(ue.Msg, "still going") {
		t.Fatalf("slow scan: %v", err)
	}
	l.Wait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := l.DryRun(ctx); !errors.As(err, &ue) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(release)
	if _, err := l.DryRun(context.Background()); err != nil {
		t.Fatalf("the scan was cancelled with its first caller: %v", err)
	}
}
