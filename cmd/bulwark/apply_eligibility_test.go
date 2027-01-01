package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// U10e (decision C, H9, H1): scan every update, auto-apply only what a human
// pinned or what carries a verified trusted signature, and never retry a
// digest that failed until a human approves it again.

var u10eDigest = "sha256:" + strings.Repeat("e", 64)

func u10eResult(level types.RiskLevel) scanner.Result {
	return scanner.Result{
		Container: docker.Container{
			ID: "old-id", Name: "sonarr",
			Image:  "lscr.io/linuxserver/sonarr:4.0.10-ls45",
			Labels: map[string]string{},
		},
		Reference:      registry.Reference{Registry: "lscr.io", Repository: "linuxserver/sonarr", Tag: "4.0.10-ls45"},
		LocalDigest:    "sha256:" + strings.Repeat("0", 64),
		RegistryDigest: u10eDigest,
		Assessment:     &types.RiskAssessment{Level: level},
	}
}

func u10eStub(health docker.HealthStatus) *stubUpdaterDocker {
	return &stubUpdaterDocker{
		startupHealth: health,
		containers: map[string]*docker.ContainerInspect{
			"old-id": sampleUpdaterInspect("old-id", "sonarr", "lscr.io/linuxserver/sonarr:4.0.10-ls45"),
		},
	}
}

func u10eUpdater(d updater.DockerClient) *updater.Updater {
	return &updater.Updater{
		Docker:         d,
		HealthTimeout:  50 * time.Millisecond,
		HealthInterval: time.Millisecond,
		StartupGrace:   time.Millisecond,
		Logger:         quietLogger(),
	}
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)) }

func approveAt(t *testing.T, st *store.Store, name, digest string, at time.Time) {
	t.Helper()
	if err := st.RecordDecision(store.ApprovalRecord{
		ApprovalKey: store.ApprovalKey{ContainerID: name, RegistryDigest: digest},
		Decision:    store.DecisionApproved,
		DecidedAt:   at,
	}); err != nil {
		t.Fatal(err)
	}
}

func signingGate(verified bool) *verify.Gate {
	g := &verify.Gate{
		Policy: verify.Policy{Enabled: true, Signature: verify.SignaturePolicy{
			Mode: verify.ModeBlock, Identities: []verify.Identity{{SANRegexp: "^https://example\\.com/.+$"}},
		}},
		Signature: &verify.FakeSignatureVerifier{Result: verify.SignatureResult{Evaluated: true, Verified: verified}},
	}
	g.Policy.Vuln = verify.VulnPolicy{Mode: verify.ModeBlock, BlockThreshold: cve.SeverityHigh}
	g.Vulns = &faultyVulnSource{}
	return g
}

// Acceptance: an unsigned, unpinned SAFE update with the default config is
// REVIEW: no apply attempt, and the notification says "needs review".
func TestU10e_DefaultConfig_UnsignedUnpinnedSafeIsReview(t *testing.T) {
	cfg := config.Defaults()
	if _, err := cfg.ApplyVerifyDefaults(true); err != nil {
		t.Fatal(err)
	}
	gate, err := buildVerifyGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(t.TempDir())
	results := []scanner.Result{u10eResult(types.RiskSafe)}
	// nil Docker: any apply attempt would panic.
	out := applyEligibleUpdates(context.Background(), results, &updater.Updater{}, st, nil, quietLogger(), gate, api.NewMetrics(), nil)
	if len(out) != 0 {
		t.Fatalf("unsigned unpinned SAFE must not be attempted, got %+v", out)
	}
	events := notifier.EventsFromScan(results, time.Now())
	adjustEventActions(events, out)
	if len(events) != 1 || events[0].Action != types.ActionNeedsReview {
		t.Fatalf("want one needs-review event, got %+v", events)
	}
	if dry := applyEligibleDryRun(context.Background(), results, &updater.Updater{}, st, quietLogger(), gate, nil); len(dry) != 0 {
		t.Fatalf("dry-run must agree, got %+v", dry)
	}
}

// Acceptance (H1): a digest that rolled back is not re-applied next cycle,
// and is applied again after a human re-approves it.
func TestU10e_RolledBackDigestHeldUntilReapproved(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Hour))
	stub := u10eStub(docker.HealthUnhealthy)
	upd := u10eUpdater(stub)
	results := []scanner.Result{u10eResult(types.RiskSafe)}
	ctx := context.Background()

	out := applyEligibleUpdates(ctx, results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["sonarr"]; !oc.RolledBack {
		t.Fatalf("cycle 1 must roll back, got %+v", oc)
	}
	if got := atomic.LoadInt32(&stub.pulls); got != 1 {
		t.Fatalf("cycle 1 pulls = %d, want 1", got)
	}
	rec, err := st.LookupFailedDigest(u10eDigest)
	if err != nil || rec == nil || !rec.RolledBack {
		t.Fatalf("rollback must be remembered, got %+v %v", rec, err)
	}

	out = applyEligibleUpdates(ctx, results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if len(out) != 0 || atomic.LoadInt32(&stub.pulls) != 1 {
		t.Fatalf("cycle 2 must not retry the rolled-back digest: out=%+v pulls=%d", out, stub.pulls)
	}

	approveAt(t, st, "sonarr", u10eDigest, rec.FailedAt.Add(time.Second))
	stub.startupHealth = docker.HealthHealthy
	stub.containers["old-id"] = sampleUpdaterInspect("old-id", "sonarr", "lscr.io/linuxserver/sonarr:4.0.10-ls45")
	out = applyEligibleUpdates(ctx, results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if _, ok := out["sonarr"]; !ok || atomic.LoadInt32(&stub.pulls) != 2 {
		t.Fatalf("after re-approval the digest must be applied again: out=%+v pulls=%d", out, stub.pulls)
	}
}

// A failure before the container is touched (pull) is remembered too, and an
// approval that predates the failure does not count as a re-approval.
func TestU10e_FailedPullHeldDespiteOlderApproval(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Hour))
	stub := u10eStub(docker.HealthHealthy)
	stub.failPull = true
	upd := u10eUpdater(stub)
	results := []scanner.Result{u10eResult(types.RiskReview)}
	applyEligibleUpdates(context.Background(), results, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	tier, why := applyEligibility(results[0], st, scanGate())
	if tier != tierFailedHold || !strings.Contains(why, "approve it again") {
		t.Fatalf("want a hold asking for re-approval, got %v %q", tier, why)
	}
}

// A pinned digest applies even though the publisher does not sign, with the
// signature axis in block mode: the pin stands in for the signature at the
// deploy-time gate AND at the updater's verify-before-pull.
func TestU10e_PinnedUnsignedAppliesUnderSignatureBlock(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Minute))
	gate := signingGate(false)
	stub := u10eStub(docker.HealthHealthy)
	upd := u10eUpdater(stub)
	upd.Verify = gate
	out := applyEligibleUpdates(context.Background(), []scanner.Result{u10eResult(types.RiskSafe)}, upd, st, nil, quietLogger(), gate, api.NewMetrics(), nil)
	if oc := out["sonarr"]; !oc.Success {
		t.Fatalf("pinned digest must apply, got %+v", oc)
	}
	if gate.Policy.Signature.Mode != verify.ModeBlock || upd.Verify != gate {
		t.Fatal("the shared gate and updater must not be mutated")
	}
	events, _ := st.ReadAudit(20)
	seen := false
	for _, e := range events {
		if e.Action == store.ActionApplyWouldBlock && strings.Contains(e.Detail, "signature_untrusted") {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("the missing signature must still be reported as would-block, got %+v", events)
	}
}

// An unpinned SAFE update applies only when the gate verifies a trusted
// signature; unverified it stays REVIEW (not "blocked"); REVIEW never rides
// on a signature alone.
func TestU10e_SignedPath(t *testing.T) {
	ctx := context.Background()
	t.Run("verified SAFE applies", func(t *testing.T) {
		st, _ := store.Open(t.TempDir())
		stub := u10eStub(docker.HealthHealthy)
		out := applyEligibleUpdates(ctx, []scanner.Result{u10eResult(types.RiskSafe)}, u10eUpdater(stub), st, nil, quietLogger(), signingGate(true), api.NewMetrics(), nil)
		if !out["sonarr"].Success {
			t.Fatalf("verified SAFE must apply, got %+v", out)
		}
	})
	t.Run("unverified SAFE is review", func(t *testing.T) {
		st, _ := store.Open(t.TempDir())
		stub := u10eStub(docker.HealthHealthy)
		out := applyEligibleUpdates(ctx, []scanner.Result{u10eResult(types.RiskSafe)}, u10eUpdater(stub), st, nil, quietLogger(), signingGate(false), api.NewMetrics(), nil)
		if len(out) != 0 || stub.pulls != 0 {
			t.Fatalf("unverified unpinned SAFE must stay review, got %+v", out)
		}
	})
	t.Run("break-glass does not stand in for a pin", func(t *testing.T) {
		st, _ := store.Open(t.TempDir())
		stub := u10eStub(docker.HealthHealthy)
		r := u10eResult(types.RiskSafe)
		r.Container.Labels = map[string]string{"bulwark.verify.break-glass": "emergency", "bulwark.verify.break-glass-expires": "2099-01-01T00:00:00Z"}
		out := applyEligibleUpdates(ctx, []scanner.Result{r}, u10eUpdater(stub), st, nil, quietLogger(), signingGate(false), api.NewMetrics(), nil)
		if len(out) != 0 || stub.pulls != 0 {
			t.Fatalf("break-glass must not auto-apply an unpinned update, got %+v", out)
		}
	})
	t.Run("signed REVIEW still needs approval", func(t *testing.T) {
		st, _ := store.Open(t.TempDir())
		if tier, _ := applyEligibility(u10eResult(types.RiskReview), st, signingGate(true)); tier != tierHold {
			t.Fatalf("REVIEW must wait for approval, got %v", tier)
		}
	})
	t.Run("dry-run runs the signature check", func(t *testing.T) {
		st, _ := store.Open(t.TempDir())
		out := applyEligibleDryRun(context.Background(), []scanner.Result{u10eResult(types.RiskSafe)}, u10eUpdater(u10eStub(docker.HealthHealthy)), st, quietLogger(), signingGate(true), nil)
		if !out["sonarr"].Success {
			t.Fatalf("dry-run should list a verified signed update, got %+v", out)
		}
		out = applyEligibleDryRun(context.Background(), []scanner.Result{u10eResult(types.RiskSafe)}, u10eUpdater(u10eStub(docker.HealthHealthy)), st, quietLogger(), signingGate(false), nil)
		if len(out) != 0 {
			t.Fatalf("dry-run must not list an unverified unpinned update, got %+v", out)
		}
	})
}

// Fail closed on state the eligibility check cannot read or record.
func TestU10e_FailClosedHolds(t *testing.T) {
	r := u10eResult(types.RiskSafe)
	if tier, why := applyEligibility(r, nil, signingGate(true)); tier != tierHold || !strings.Contains(why, "no data store") {
		t.Fatalf("nil store must hold, got %v %q", tier, why)
	}
	st, _ := store.Open(t.TempDir())
	noDigest := r
	noDigest.RegistryDigest = ""
	if tier, _ := applyEligibility(noDigest, st, signingGate(true)); tier != tierHold {
		t.Fatal("no registry digest must hold")
	}
	breaking := u10eResult(types.RiskBreaking)
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
	if tier, _ := applyEligibility(breaking, st, signingGate(true)); tier != tierHold {
		t.Fatal("BREAKING never auto-applies, even approved")
	}
	if err := os.WriteFile(st.DataDir+"/failed-applies.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tier, why := applyEligibility(r, st, signingGate(true)); tier != tierHold || !strings.Contains(why, "unreadable") {
		t.Fatalf("corrupt failure memory must hold, got %v %q", tier, why)
	}
	st2, _ := store.Open(t.TempDir())
	if err := os.WriteFile(st2.DataDir+"/approvals.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tier, why := applyEligibility(r, st2, signingGate(true)); tier != tierHold || !strings.Contains(why, "approval state") {
		t.Fatalf("corrupt approvals must hold, got %v %q", tier, why)
	}
}

// The newest decision wins across the name and container-ID keys, so a
// re-approval is never shadowed by an older record under the other key.
func TestU10e_LatestDecisionAcrossKeys(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	r := u10eResult(types.RiskReview)
	old := time.Now().UTC().Add(-time.Hour)
	if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "old-id", RegistryDigest: u10eDigest}, Decision: store.DecisionRejected, DecidedAt: old}); err != nil {
		t.Fatal(err)
	}
	if tier, _ := applyEligibility(r, st, scanGate()); tier != tierHold {
		t.Fatal("rejected by ID key must hold")
	}
	approveAt(t, st, "sonarr", u10eDigest, old.Add(time.Minute))
	if tier, _ := applyEligibility(r, st, scanGate()); tier != tierPinned {
		t.Fatal("the newer name-keyed approval must win")
	}
}

// An approval silences "needs review", never the outcome of an apply.
func TestU10e_ApprovalDoesNotSilenceApplyOutcome(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
	// An AutoUpdated outcome is not a failure: only the apply attempt keeps it.
	ev := []notifier.Event{{Container: "sonarr", RegistryDigest: u10eDigest, Action: types.ActionAutoUpdated}}
	kept, silenced := filterByApproval(st, ev, map[string]applyOutcome{"sonarr": {Success: true}}, nil, quietLogger())
	if len(kept) != 1 || silenced != 0 {
		t.Fatalf("the outcome of an approved apply must notify, kept=%v silenced=%d", kept, silenced)
	}
	ev[0].Action = types.ActionNeedsReview
	kept, silenced = filterByApproval(st, ev, nil, nil, quietLogger())
	if len(kept) != 0 || silenced != 1 {
		t.Fatalf("with no apply attempt an approval still silences, kept=%v silenced=%d", kept, silenced)
	}
}

// A human reject holds even a signed SAFE update.
func TestU10e_RejectHoldsSignedSafe(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "sonarr", RegistryDigest: u10eDigest}, Decision: store.DecisionRejected}); err != nil {
		t.Fatal(err)
	}
	if tier, why := applyEligibility(u10eResult(types.RiskSafe), st, signingGate(true)); tier != tierHold || !strings.Contains(why, "rejected") {
		t.Fatalf("a rejected digest must hold, got %v %q", tier, why)
	}
}

// An approvals file that lost its contents must hold a rejected update, not
// forget the rejection.
func TestApplyEligibility_EmptyApprovalsFileHolds(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "sonarr", RegistryDigest: u10eDigest}, Decision: store.DecisionRejected}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.DataDir, "approvals.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if tier, why := applyEligibility(u10eResult(types.RiskSafe), st, signingGate(true)); tier != tierHold || !strings.Contains(why, "empty (damaged)") {
		t.Fatalf("an empty approvals file must hold, got %v %q", tier, why)
	}
}

// A failure whose record cannot be written is still not retried by this
// process (in-memory backstop), until a human approves it again.
func TestU10e_UnrecordedFailureBackstop(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	digest := "sha256:" + strings.Repeat("d", 64)
	approveAt(t, st, "lidarr", digest, time.Now().UTC().Add(-time.Hour))
	r := u10eResult(types.RiskSafe)
	r.Container.Name, r.RegistryDigest = "lidarr", digest
	t.Cleanup(unrecordedFailures.reset)
	unrecordedFailures.add(store.FailedApplyRecord{ContainerName: "lidarr", RegistryDigest: digest, FailedAt: time.Now().UTC(), RolledBack: true})
	if tier, why := applyEligibility(r, st, scanGate()); tier != tierFailedHold || !strings.Contains(why, "rolled back") {
		t.Fatalf("an unrecorded failure must still hold in this process, got %v %q", tier, why)
	}
	approveAt(t, st, "lidarr", digest, time.Now().UTC().Add(time.Second))
	if tier, _ := applyEligibility(r, st, scanGate()); tier != tierPinned {
		t.Fatal("re-approval after the failure must release it")
	}
}

// An approval older than the failure no longer silences the notification.
func TestU10e_HeldAfterFailureKeepsNotifying(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Hour))
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerName: "sonarr", RegistryDigest: u10eDigest}); err != nil {
		t.Fatal(err)
	}
	ev := []notifier.Event{{Container: "sonarr", RegistryDigest: u10eDigest, Action: types.ActionNeedsReview}}
	if kept, _ := filterByApproval(st, ev, nil, nil, quietLogger()); len(kept) != 1 {
		t.Fatal("a digest held after failure must keep notifying until re-approved")
	}
}

// Decision C, "scan every update": without a blocking vulnerability scan,
// nothing auto-applies, approved or not, and the hold names the fix.
func TestU10e_NoScannerHoldsEvenPinned(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
	noScan := &verify.Gate{Policy: verify.Policy{Enabled: true, Signature: verify.SignaturePolicy{Mode: verify.ModeBlock}}}
	for name, g := range map[string]*verify.Gate{"verify off": nil, "no vuln axis": noScan, "signed but unscanned": func() *verify.Gate {
		g := signingGate(true)
		g.Policy.Vuln = verify.VulnPolicy{}
		return g
	}()} {
		for _, level := range []types.RiskLevel{types.RiskSafe, types.RiskReview} {
			if tier, why := applyEligibility(u10eResult(level), st, g); tier != tierHold || !strings.Contains(why, "vulnerability scan") {
				t.Fatalf("%s/%v: want a hold naming the missing scanner, got %v %q", name, level, tier, why)
			}
		}
	}
}

// Review 2, finding 2: an older stored failure plus a re-approval must not
// mask a newer failure that only reached the in-memory backstop.
func TestU10e_NewerBackstopFailureWins(t *testing.T) {
	t.Cleanup(unrecordedFailures.reset)
	st, _ := store.Open(t.TempDir())
	t1 := time.Now().UTC().Add(-time.Hour)
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerName: "sonarr", RegistryDigest: u10eDigest, FailedAt: t1}); err != nil {
		t.Fatal(err)
	}
	approveAt(t, st, "sonarr", u10eDigest, t1.Add(time.Minute))
	if tier, _ := applyEligibility(u10eResult(types.RiskSafe), st, scanGate()); tier != tierPinned {
		t.Fatal("re-approval after the stored failure releases it")
	}
	unrecordedFailures.add(store.FailedApplyRecord{ContainerName: "sonarr", RegistryDigest: u10eDigest, FailedAt: t1.Add(2 * time.Minute), RolledBack: true})
	if tier, _ := applyEligibility(u10eResult(types.RiskSafe), st, scanGate()); tier != tierFailedHold {
		t.Fatal("a newer unrecorded failure must hold despite the older stored one")
	}
}

// Review 2, finding 4: when the apply phase ran, an approved update with no
// outcome was held and keeps notifying.
func TestU10e_HeldApprovedKeepsNotifying(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
	ev := []notifier.Event{{Container: "sonarr", RegistryDigest: u10eDigest, Action: types.ActionNeedsReview}}
	if kept, _ := filterByApproval(st, ev, nil, map[string]bool{"sonarr": true}, quietLogger()); len(kept) != 1 {
		t.Fatal("an approved update held by the apply phase must keep notifying")
	}
}

// Review 2, finding 1: a digest with no scan report is not clean. With a real
// report-dir source, a pinned SAFE update whose digest was never scanned is
// blocked, never applied.
func TestU10e_UnscannedDigestIsNotClean(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
	gate := scanGate()
	gate.Vulns = cve.TrivyDirSource{Dir: t.TempDir()} // empty: nothing scanned
	stub := u10eStub(docker.HealthHealthy)
	out := applyEligibleUpdates(context.Background(), []scanner.Result{u10eResult(types.RiskSafe)}, u10eUpdater(stub), st, nil, quietLogger(), gate, api.NewMetrics(), nil)
	if oc := out["sonarr"]; !oc.Blocked || stub.pulls != 0 {
		t.Fatalf("an unscanned digest must be blocked, got %+v pulls=%d", oc, stub.pulls)
	}
}

// Review 3, finding 1: break-glass never waves through a digest nobody
// scanned, for a pinned or a signed update.
func TestU10e_BreakGlassDoesNotCoverUnscanned(t *testing.T) {
	for name, pinned := range map[string]bool{"pinned": true, "signed": false} {
		t.Run(name, func(t *testing.T) {
			st, _ := store.Open(t.TempDir())
			if pinned {
				approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
			}
			gate := signingGate(true)
			gate.Vulns = cve.TrivyDirSource{Dir: t.TempDir()} // nothing scanned
			r := u10eResult(types.RiskSafe)
			// A VALID break-glass (within the 30-day cap): a far-future expiry
			// would be refused on its own and prove nothing here.
			r.Container.Labels = breakGlassLabels()
			stub := u10eStub(docker.HealthHealthy)
			out := applyEligibleUpdates(context.Background(), []scanner.Result{r}, u10eUpdater(stub), st, nil, quietLogger(), gate, api.NewMetrics(), nil)
			if oc := out["sonarr"]; !oc.Blocked || stub.pulls != 0 {
				t.Fatalf("break-glass must not apply an unscanned digest, got %+v pulls=%d", oc, stub.pulls)
			}
		})
	}
}

// Review 4, finding 1: a dependency held by the failure memory keeps its
// compose dependents skipped on later cycles (no half-updated stack).
func TestU10e_FailedDependencyKeepsStackSkipped(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	fd, fr, stubDoc := buildComposeFixture(t, []composeSpec{
		{name: "db", project: "demo", imageRef: "ghcr.io/owner/db:1.0", imageID: "sha256:l-db"},
		{name: "web", project: "demo", dependsOn: "db:service_started:true", imageRef: "ghcr.io/owner/web:1.0", imageID: "sha256:l-web"},
	}, docker.HealthUnhealthy)
	upd := &updater.Updater{Docker: stubDoc, HealthTimeout: 50 * time.Millisecond, HealthInterval: time.Millisecond, StartupGrace: time.Millisecond}
	pinAll(t, st, fd, fr)
	deps := scanDeps{Docker: fd, Registry: fr, Store: st, Updater: upd, Gate: scanGate()}
	for cycle := 1; cycle <= 2; cycle++ {
		var stdout, stderr bytes.Buffer
		if err := cmdScanWith(withNoSnapshotBackendConfig(t, "--no-fetch-notes", "--no-color", "--apply"), &stdout, &stderr, deps); err != nil {
			t.Fatalf("cycle %d: %v", cycle, err)
		}
		if got := atomic.LoadInt32(&stubDoc.pulls); got != 1 {
			t.Fatalf("cycle %d: pulls = %d, want 1 (db once, web never while db is held)", cycle, got)
		}
	}
}

// Acceptance (daemon): `run --apply` with verify explicitly off logs the loud
// warning at startup.
func TestU10e_RunWarnsWhenVerifyExplicitlyOff(t *testing.T) {
	cfgPath := t.TempDir() + "/bulwark.yaml"
	if err := os.WriteFile(cfgPath, []byte("verify:\n  enabled: false\nsnapshots:\n  allow_apply_without_backend: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- cmdRunWith([]string{"--listen", addr, "--config", cfgPath, "--no-docker", "--apply", "--data-dir", t.TempDir(), "--no-fetch-notes"},
			&stdout, &stderr, runDeps{Ctx: ctx, Updater: &updater.Updater{}})
	}()
	select {
	case err := <-done:
		t.Fatalf("run exited early: %v; stderr=%s", err, stderr.String())
	case <-time.After(500 * time.Millisecond):
	}
	cancel()
	<-done
	if !strings.Contains(stderr.String(), "NOTHING will auto-apply") {
		t.Fatalf("run --apply with verify off must warn loudly at startup; stderr=%s", stderr.String())
	}
}

// Review 5, finding 1: outside the maintenance window only urgent updates are
// applied, but a failed-held dependency must still stack-skip its urgent
// dependent.
func TestU10e_UrgentSubsetKeepsFailedDependencyStackSkip(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	mk := func(name, deps string, digest string) scanner.Result {
		r := u10eResult(types.RiskSafe)
		r.Container.ID, r.Container.Name, r.RegistryDigest = "id-"+name, name, digest
		r.Container.Labels = map[string]string{"com.docker.compose.project": "demo", "com.docker.compose.service": name}
		if deps != "" {
			r.Container.Labels["com.docker.compose.depends_on"] = deps
		}
		return r
	}
	db := mk("db", "", "sha256:"+strings.Repeat("1", 64))
	web := mk("web", "db:service_started:true", "sha256:"+strings.Repeat("2", 64))
	pinResults(t, st, []scanner.Result{db, web})
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerName: "db", RegistryDigest: db.RegistryDigest, RolledBack: true}); err != nil {
		t.Fatal(err)
	}
	subset := withFailedHolds([]scanner.Result{web}, []scanner.Result{db, web}, st, scanGate())
	if len(subset) != 2 {
		t.Fatalf("the failed-held dependency must ride along, got %d results", len(subset))
	}
	// nil Docker: an attempted apply of web would panic.
	out := applyEligibleUpdates(context.Background(), subset, &updater.Updater{}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["web"]; !oc.StackSkipped || oc.StackPeer != "db" {
		t.Fatalf("web must be stack-skipped behind the held db, got %+v", out)
	}
	if _, ok := out["db"]; ok {
		t.Fatal("db is held, never attempted")
	}
}

// Review 6, finding 1: a failed dependency that a human then rejected is still
// a held failed dependency and keeps its dependents skipped.
func TestU10e_RejectedFailedDependencyKeepsStackSkipped(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	r := u10eResult(types.RiskSafe)
	if err := st.RecordFailedApply(store.FailedApplyRecord{ContainerName: "sonarr", RegistryDigest: u10eDigest, RolledBack: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDecision(store.ApprovalRecord{ApprovalKey: store.ApprovalKey{ContainerID: "sonarr", RegistryDigest: u10eDigest}, Decision: store.DecisionRejected}); err != nil {
		t.Fatal(err)
	}
	if tier, why := applyEligibility(r, st, scanGate()); tier != tierFailedHold || !strings.Contains(why, "rejected") {
		t.Fatalf("want a failed hold naming the reject, got %v %q", tier, why)
	}
}

// Merge review: a verify-before-pull refusal touched nothing, so it is a
// deduped hold, not a repeated "Update FAILED" alarm, and not a failure record.
func TestU10e_VerifyBeforePullRefusalIsAHold(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC())
	stub := u10eStub(docker.HealthHealthy)
	upd := u10eUpdater(stub)
	upd.Verify = &verify.Gate{Policy: verify.Policy{Enabled: true, Vuln: verify.VulnPolicy{Mode: verify.ModeBlock, BlockThreshold: cve.SeverityHigh}}, Vulns: highVulnSource{}}
	out := applyEligibleUpdates(context.Background(), []scanner.Result{u10eResult(types.RiskSafe)}, upd, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	oc := out["sonarr"]
	if !oc.Blocked || !strings.HasPrefix(oc.HoldReason, "verify-before-pull") || stub.pulls != 0 {
		t.Fatalf("want a verify-before-pull hold, got %+v pulls=%d", oc, stub.pulls)
	}
	events := notifier.EventsFromScan([]scanner.Result{u10eResult(types.RiskSafe)}, time.Now())
	adjustEventActions(events, out)
	if events[0].IsFailure() && events[0].Action != types.ActionBlocked {
		t.Fatalf("must not be labelled a failure, got %v", events[0].Action)
	}
	if rec, _ := st.LookupFailedDigest(u10eDigest); rec != nil {
		t.Fatal("a refusal before the pull is not a failure of the update")
	}
}

// A per-image trigger carries an unselected peer as a hold only when a full
// cycle might apply it. A cooldown-deferred (unpinned) peer waits in a full
// cycle and holds nothing, so it is not carried; an eligible one is.
func TestWithPeerHolds_SkipsCooldownDeferredPeer(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	peer := u10eResult(types.RiskSafe)
	sel := u10eResult(types.RiskSafe)
	sel.Container.Name, sel.Container.ID = "app", "app-id"
	if got := withPeerHolds([]scanner.Result{sel}, []scanner.Result{sel, peer}, st, signingGate(true)); len(got) != 2 || !got[1].HoldOnly {
		t.Fatalf("an eligible unselected peer must ride along as HoldOnly, got %d results", len(got))
	}
	peer.CooldownReason = "image younger than cooldown"
	if got := withPeerHolds([]scanner.Result{sel}, []scanner.Result{sel, peer}, st, signingGate(true)); len(got) != 1 {
		t.Fatalf("a cooldown-deferred peer must not be carried, got %d results", len(got))
	}
}
