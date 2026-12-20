package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// U10n trust-gate follow-ups: one regression test per item.

// breakGlassLabels is a valid, unexpired break-glass (within the 30-day cap).
func breakGlassLabels() map[string]string {
	return map[string]string{
		"bulwark.verify.break-glass":         "accepted risk",
		"bulwark.verify.break-glass-expires": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	}
}

// Item 1, apply side: an approval of digest X under a tag never covers a
// newer digest Y the tag points at later (approvals were already keyed by
// digest; this pins it). The new binding at approval time, which stops a
// reviewer of X from recording an approval of Y, is tested by
// TestCmdQueueApprove_BindsToReviewedDigest and
// TestPostDecision_ApprovalBindsToReviewedDigest.
func TestU10n_ApprovalOfOldDigestDoesNotApplyNewDigest(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	reviewed := "sha256:" + strings.Repeat("a", 64)
	approveAt(t, st, "sonarr", reviewed, time.Now().UTC())
	r := u10eResult(types.RiskReview) // same tag, registry now advertises u10eDigest
	stub := u10eStub(docker.HealthHealthy)
	out := applyEligibleUpdates(context.Background(), []scanner.Result{r}, u10eUpdater(stub), st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if _, ok := out["sonarr"]; ok || atomic.LoadInt32(&stub.pulls) != 0 {
		t.Fatalf("a new digest under an approved tag must wait for review, got %+v pulls=%d", out, stub.pulls)
	}
	if tier, _ := applyEligibility(r, st, scanGate()); tier != tierHold {
		t.Fatalf("tier = %v, want hold", tier)
	}
}

// Item 2: the updater's own verify-before-pull never honours break-glass when
// the vulnerability scan errored. The deploy-time gate is not consulted
// here: this calls the updater directly, as any future caller might.
func TestU10n_VerifyBeforePullIgnoresBreakGlassOnScanError(t *testing.T) {
	for name, src := range map[string]cve.Source{
		"scanner error": &faultyVulnSource{errFor: map[string]error{pinnedRef(u10eResult(types.RiskSafe)): errors.New("trivy timed out")}},
		"no report":     cve.TrivyDirSource{Dir: t.TempDir()},
	} {
		t.Run(name, func(t *testing.T) {
			gate := signingGate(false) // signature fails too: break-glass would otherwise apply
			gate.Vulns = src
			stub := u10eStub(docker.HealthHealthy)
			u := u10eUpdater(stub)
			u.Verify = gate
			res := u.ApplyWithOptions(context.Background(), "old-id", pinnedRef(u10eResult(types.RiskSafe)), updater.ApplyOptions{Labels: breakGlassLabels()})
			if !res.VerifyBlocked || res.VerifyBreakGlass || atomic.LoadInt32(&stub.pulls) != 0 || !strings.Contains(res.Err.Error(), "break-glass not honoured") {
				t.Fatalf("break-glass must not cover an unscanned digest: blocked=%v breakglass=%v pulls=%d err=%v", res.VerifyBlocked, res.VerifyBreakGlass, stub.pulls, res.Err)
			}
		})
	}
	// Control: a scanned digest with a known blocking CVE is what break-glass is for.
	gate := signingGate(true)
	gate.Vulns = staticVulns{{ID: "CVE-2026-0001", Severity: cve.SeverityCritical}}
	stub := u10eStub(docker.HealthHealthy)
	u := u10eUpdater(stub)
	u.Verify = gate
	res := u.ApplyWithOptions(context.Background(), "old-id", pinnedRef(u10eResult(types.RiskSafe)), updater.ApplyOptions{Labels: breakGlassLabels()})
	if res.VerifyBlocked || !res.VerifyBreakGlass {
		t.Fatalf("break-glass over a known CVE must still be honoured: %+v", res)
	}
}

type staticVulns []cve.Vuln

func (s staticVulns) Vulns(context.Context, string) ([]cve.Vuln, error) { return s, nil }

// Item 3: a held failed dependency whose scan errored this cycle still
// stack-skips its compose peers and its depends-on dependents, judged the
// same way as on a cycle where its scan succeeds.
func TestU10n_ErroredScanFailedDependencyStackSkips(t *testing.T) {
	failedDigest := "sha256:" + strings.Repeat("1", 64)
	mk := func(name, project string) scanner.Result {
		r := u10eResult(types.RiskSafe)
		r.Container.ID, r.Container.Name, r.RegistryDigest = "id-"+name, name, ""
		r.Container.CreatedAt = time.Now().UTC().Add(-24 * time.Hour)
		if project != "" {
			r.Container.Labels = map[string]string{"com.docker.compose.project": project, "com.docker.compose.service": name}
		}
		return r
	}
	// history records a previous good scan of db with candidate digest d.
	// Scan history is recorded 30 minutes ago and failures an hour ago,
	// unless a case says otherwise.
	historyAt := func(t *testing.T, st *store.Store, d string, at time.Time) {
		t.Helper()
		// A recorded good scan knows both digests; with no update the
		// registry digest is the running one.
		running := "sha256:" + strings.Repeat("9", 64)
		reg := d
		if reg == "" {
			reg = running
		}
		row := store.ScanResultRecord{ContainerID: "id-db", ContainerName: "db", UpdateAvailable: d != "", LocalDigest: running, RegistryDigest: reg, Level: types.RiskSafe}
		if _, err := st.RecordScan(store.ScanRecord{StartedAt: at, Results: []store.ScanResultRecord{row}}); err != nil {
			t.Fatal(err)
		}
	}
	history := func(t *testing.T, st *store.Store, d string) {
		t.Helper()
		historyAt(t, st, d, time.Now().UTC().Add(-30*time.Minute))
	}
	fail := func(t *testing.T, st *store.Store, id, name, d string) {
		t.Helper()
		if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerID: id, ContainerName: name, RegistryDigest: d, RolledBack: true, FailedAt: time.Now().UTC().Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	setup := func(t *testing.T, project string) (*store.Store, scanner.Result, scanner.Result) {
		st, _ := store.Open(t.TempDir())
		db := mk("db", project)
		db.Err = errors.New("registry resolve: 503")
		web := mk("web", project)
		web.RegistryDigest = "sha256:" + strings.Repeat("2", 64)
		if project == "" {
			web.Dependencies = []string{"db"}
		}
		pinResults(t, st, []scanner.Result{web})
		return st, db, web
	}
	for name, project := range map[string]string{"compose peer": "demo", "depends-on label": ""} {
		t.Run(name, func(t *testing.T) {
			st, db, web := setup(t, project)
			history(t, st, failedDigest)
			fail(t, st, "id-db", "db", failedDigest)
			// nil Docker: an attempted apply of web would panic.
			out := applyEligibleUpdates(context.Background(), []scanner.Result{db, web}, &updater.Updater{}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
			if oc := out["web"]; !oc.StackSkipped || oc.StackPeer != "db" {
				t.Fatalf("web must be stack-skipped behind the held db, got %+v", out)
			}
			if sub := withFailedHolds([]scanner.Result{web}, []scanner.Result{db, web}, st, scanGate()); len(sub) != 2 {
				t.Fatalf("the urgent subset must carry the held db along, got %d", len(sub))
			}
		})
	}
	held := map[string]func(*testing.T, *store.Store, *scanner.Result){
		// A recreate is not a review: the hold stays.
		"recreated since the failure": func(t *testing.T, st *store.Store, db *scanner.Result) {
			history(t, st, failedDigest)
			fail(t, st, "id-db", "db", failedDigest)
			db.Container.CreatedAt = time.Now().UTC()
		},
		// Keyed by digest: a failure of the same digest on another container.
		"failed on another container": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			history(t, st, failedDigest)
			fail(t, st, "id-app1", "app1", failedDigest)
		},
		// Round 2: a failure recorded after the last recorded scan (crash
		// before the scan was written, or another process) is not hidden by
		// that older scan.
		"failure newer than the last recorded scan": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			historyAt(t, st, "", time.Now().UTC().Add(-2*time.Hour))
			fail(t, st, "id-db", "db", failedDigest)
		},
		"failure newer than a scan naming another digest": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			historyAt(t, st, "sha256:"+strings.Repeat("3", 64), time.Now().UTC().Add(-2*time.Hour))
			fail(t, st, "id-db", "db", failedDigest)
		},
		"no history, own failure": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			fail(t, st, "id-db", "db", failedDigest)
		},
		"no history, recreated": func(t *testing.T, st *store.Store, db *scanner.Result) {
			fail(t, st, "id-db", "db", failedDigest)
			db.Container.CreatedAt = time.Now().UTC()
		},
		"unreadable failure memory": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			history(t, st, failedDigest)
			if err := os.WriteFile(filepath.Join(st.DataDir, "failed-applies.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable history": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			history(t, st, failedDigest)
			files, _ := filepath.Glob(filepath.Join(st.DataDir, "history", "scan-*.json"))
			for _, f := range files {
				if err := os.WriteFile(f, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		},
	}
	for name, arrange := range held {
		t.Run("held when "+name, func(t *testing.T) {
			st, db, _ := setup(t, "demo")
			arrange(t, st, &db)
			if why := erroredScanHold(db, st, scanGate(), newScanHistory(st)); why == "" {
				t.Fatal("must hold")
			}
		})
	}
	released := map[string]func(*testing.T, *store.Store, *scanner.Result){
		"re-approved after the failure": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			history(t, st, failedDigest)
			fail(t, st, "id-db", "db", failedDigest)
			approveAt(t, st, "db", failedDigest, time.Now().UTC())
		},
		"the candidate is running": func(t *testing.T, st *store.Store, db *scanner.Result) {
			history(t, st, failedDigest)
			fail(t, st, "id-db", "db", failedDigest)
			db.LocalDigest = failedDigest
		},
		// The tag moved on from a failed digest to one that never failed.
		"stale failure, new candidate": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			fail(t, st, "id-db", "db", failedDigest)
			history(t, st, "sha256:"+strings.Repeat("3", 64))
		},
		"last good scan found no update": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			fail(t, st, "id-db", "db", failedDigest)
			history(t, st, "")
		},
		"no history, re-approved": func(t *testing.T, st *store.Store, _ *scanner.Result) {
			fail(t, st, "id-db", "db", failedDigest)
			approveAt(t, st, "db", failedDigest, time.Now().UTC())
		},
		// A locally built image whose registry lookup always fails must not
		// freeze its stack.
		"nothing on record": func(*testing.T, *store.Store, *scanner.Result) {},
	}
	for name, arrange := range released {
		t.Run("released when "+name, func(t *testing.T) {
			st, db, _ := setup(t, "demo")
			arrange(t, st, &db)
			if why := erroredScanHold(db, st, scanGate(), newScanHistory(st)); why != "" {
				t.Fatalf("must not hold: %s", why)
			}
		})
	}
}

// Item 4: a Trivy report with no Results, or a Grype report with no matches
// field, is not a clean scan: a pinned update is blocked, never applied.
func TestU10n_EmptyScannerReportBlocks(t *testing.T) {
	ref := pinnedRef(u10eResult(types.RiskSafe))
	reports := map[string]struct {
		src  func(dir string) cve.Source
		body string
	}{
		"trivy no Results":   {func(d string) cve.Source { return cve.TrivyDirSource{Dir: d} }, `{"ArtifactName":"` + ref + `"}`},
		"trivy null Results": {func(d string) cve.Source { return cve.TrivyDirSource{Dir: d} }, `{"ArtifactName":"` + ref + `","Results":null}`},
		"trivy [] Results":   {func(d string) cve.Source { return cve.TrivyDirSource{Dir: d} }, `{"ArtifactName":"` + ref + `","Results":[]}`},
		"trivy secret only":  {func(d string) cve.Source { return cve.TrivyDirSource{Dir: d} }, `{"ArtifactName":"` + ref + `","Results":[{"Target":"/app/.env","Class":"secret"}]}`},
		"grype no matches":   {func(d string) cve.Source { return cve.GrypeDirSource{Dir: d} }, `{"source":{"target":{"userInput":"` + ref + `"}}}`},
	}
	for name, tc := range reports {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "r.json"), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			st, _ := store.Open(t.TempDir())
			approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
			gate := scanGate()
			gate.Vulns = tc.src(dir)
			stub := u10eStub(docker.HealthHealthy)
			out := applyEligibleUpdates(context.Background(), []scanner.Result{u10eResult(types.RiskSafe)}, u10eUpdater(stub), st, nil, quietLogger(), gate, api.NewMetrics(), nil)
			if oc := out["sonarr"]; !oc.Blocked || atomic.LoadInt32(&stub.pulls) != 0 {
				t.Fatalf("an empty report must block, got %+v pulls=%d", oc, stub.pulls)
			}
		})
	}
}

// Item 5: the failure memory is keyed by digest. A container recreated under
// a new name and ID (a compose project rename, say) still finds the digest
// held, and so does another container that would move onto it.
func TestU10n_FailureHoldFollowsDigestNotName(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Hour))
	stub := u10eStub(docker.HealthUnhealthy)
	upd := u10eUpdater(stub)
	r := u10eResult(types.RiskSafe)
	if oc := applyEligibleUpdates(context.Background(), []scanner.Result{r}, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)["sonarr"]; !oc.RolledBack {
		t.Fatalf("setup: must roll back, got %+v", oc)
	}
	rec, err := st.LookupFailedDigest(u10eDigest)
	if err != nil || rec == nil || rec.ContainerID != "old-id" || rec.ContainerName != "sonarr" {
		t.Fatalf("the failure must record container ID and name: %+v %v", rec, err)
	}
	renamed := r
	renamed.Container.ID, renamed.Container.Name = "new-id", "media-sonarr-1"
	approveAt(t, st, "media-sonarr-1", u10eDigest, time.Now().UTC().Add(-time.Minute)) // approved before the failure
	if tier, why := applyEligibility(renamed, st, scanGate()); tier != tierFailedHold || !strings.Contains(why, "on container sonarr") {
		t.Fatalf("renamed container must stay held, got %v %q", tier, why)
	}
	approveAt(t, st, "media-sonarr-1", u10eDigest, time.Now().UTC().Add(time.Second))
	if tier, _ := applyEligibility(renamed, st, scanGate()); tier != tierPinned {
		t.Fatal("a re-approval after the failure releases it")
	}
}

// A monitor-only container is never applied, so even a failure on record
// does not make it a hold for its stack.
func TestU10n_MonitorOnlyErroredScanIsNotAHold(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	mk := func(name string) scanner.Result {
		r := u10eResult(types.RiskSafe)
		r.Container.ID, r.Container.Name = "id-"+name, name
		r.Container.Labels = map[string]string{"com.docker.compose.project": "demo", "com.docker.compose.service": name}
		return r
	}
	db := mk("db")
	db.RegistryDigest, db.Err, db.MonitorOnly = "", errors.New("registry resolve: 503"), true
	web := mk("web")
	web.RegistryDigest = "sha256:" + strings.Repeat("2", 64)
	pinResults(t, st, []scanner.Result{web})
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerID: "id-db", ContainerName: "db", RegistryDigest: "sha256:" + strings.Repeat("1", 64)}); err != nil {
		t.Fatal(err)
	}
	stub := u10eStub(docker.HealthHealthy)
	stub.containers["id-web"] = sampleUpdaterInspect("id-web", "web", "lscr.io/linuxserver/sonarr:4.0.10-ls45")
	out := applyEligibleUpdates(context.Background(), []scanner.Result{db, web}, u10eUpdater(stub), st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["web"]; oc.StackSkipped {
		t.Fatalf("a monitor-only peer must not hold its stack, got %+v", out)
	}
}
