package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

func TestReconcile_NewTagCandidateCarriesAllThreeReviewFields(t *testing.T) {
	v := verify.Verdict{
		Decision:  verify.DecisionWarn,
		Signature: verify.SignatureResult{Evaluated: true, Verified: true, Identity: "ci@example.com"},
		Vuln:      verify.VulnResult{Evaluated: true},
	}
	r, rec, _ := newReconciler(v, nil)
	r.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	u := upd()
	u.ReleaseURL = "https://example.com/acme/app/releases/tag/1.2.4"
	u.Changelog = "Fixes a crash on startup."
	if _, err := r.Reconcile(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	rv := rec.set["web/nginx"].Review
	if rv == nil {
		t.Fatal("candidate has no review")
	}
	if rv.Signature != store.ReviewSignatureVerified || rv.SignatureDetail != "ci@example.com" {
		t.Errorf("signature = %q (%q)", rv.Signature, rv.SignatureDetail)
	}
	if rv.Scan != store.ReviewScanClean || rv.BlockingVulns != 0 {
		t.Errorf("scan = %q blocking=%d", rv.Scan, rv.BlockingVulns)
	}
	if rv.Changelog != u.ReleaseURL || rv.ChangelogText != u.Changelog {
		t.Errorf("changelog = %q / %q", rv.Changelog, rv.ChangelogText)
	}
	if rv.Decision != "warn" || rv.GatedAt != "2026-01-02T03:04:05Z" {
		t.Errorf("decision/gated_at = %q / %q", rv.Decision, rv.GatedAt)
	}
	if got := rec.set["web/nginx"].CanaryState; got != store.CanaryCandidate {
		t.Fatalf("a new-tag candidate must stay a candidate for manual promotion, got %q", got)
	}
}

func TestBuildReview_MissingDataIsNeverClean(t *testing.T) {
	// Nothing evaluated at all.
	rv := BuildReview(verify.Verdict{Decision: verify.DecisionAllow}, Update{}, time.Unix(0, 0))
	if rv.Signature != store.ReviewSignatureNotChecked || rv.Scan != store.ReviewScanNotScanned {
		t.Errorf("unevaluated verdict = signature %q scan %q", rv.Signature, rv.Scan)
	}
	if rv.Changelog != "" || rv.ChangelogText != "" {
		t.Errorf("no changelog supplied but got %q / %q", rv.Changelog, rv.ChangelogText)
	}
	// Axes ran but errored: unknown, error text not copied.
	rv = BuildReview(verify.Verdict{
		Signature: verify.SignatureResult{Evaluated: true, Err: errors.New("cosign: exec /usr/bin/cosign failed")},
		Vuln:      verify.VulnResult{Evaluated: true, Err: errors.New("trivy down")},
	}, Update{}, time.Unix(0, 0))
	if rv.Signature != store.ReviewSignatureUnknown || rv.Scan != store.ReviewScanUnknown {
		t.Errorf("errored verdict = signature %q scan %q", rv.Signature, rv.Scan)
	}
	if strings.Contains(rv.SignatureDetail, "cosign") {
		t.Errorf("error text leaked into detail: %q", rv.SignatureDetail)
	}
	// Unsigned and vulnerable.
	rv = BuildReview(verify.Verdict{
		Signature: verify.SignatureResult{Evaluated: true, Detail: "no signature found"},
		Vuln: verify.VulnResult{Evaluated: true, Highest: cve.SeverityCritical,
			Blocking: []cve.Vuln{{ID: "CVE-2099-0001", Severity: cve.SeverityCritical}}},
	}, Update{}, time.Unix(0, 0))
	if rv.Signature != store.ReviewSignatureUnverified || rv.Scan != store.ReviewScanVulnerable || rv.BlockingVulns != 1 || rv.HighestSeverity != "critical" {
		t.Errorf("unsigned+vulnerable review = %+v", rv)
	}
}

func TestBuildReview_ChangelogSanitised(t *testing.T) {
	rv := BuildReview(verify.Verdict{}, Update{ReleaseURL: "javascript:alert(1)", Changelog: strings.Repeat("é", 900)}, time.Unix(0, 0))
	if rv.Changelog != "" {
		t.Errorf("non-http release URL kept: %q", rv.Changelog)
	}
	if n := len([]rune(rv.ChangelogText)); n != maxChangelogText+3 || !strings.HasSuffix(rv.ChangelogText, "...") {
		t.Errorf("changelog excerpt not truncated: %d runes", n)
	}
}

func TestBuildReview_CleanRecordsTheThreshold(t *testing.T) {
	rv := BuildReview(verify.Verdict{Decision: verify.DecisionAllow, Vuln: verify.VulnResult{Evaluated: true, Threshold: cve.SeverityCritical, BelowThreshold: 2}}, Update{}, time.Unix(0, 0))
	if rv.Scan != store.ReviewScanClean || rv.BlockThreshold != "critical" || rv.BelowThreshold != 2 {
		t.Fatalf("review = %+v", rv)
	}
	if got := rv.ScanDisplay(); got != "passed (none at or above critical); 2 below it" {
		t.Fatalf("display = %q", got)
	}
}
