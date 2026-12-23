package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/store"
)

func TestListCandidates(t *testing.T) {
	dir := t.TempDir()
	ps := store.OpenPinStore(dir)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ps.Set("web/app", store.PinRecord{Ref: "nginx:1.27", IndexDigest: "sha256:abc", CanaryState: store.CanaryCandidate, Service: "app"}))
	must(ps.Set("web/canary", store.PinRecord{Ref: "redis:7", IndexDigest: "sha256:def", CanaryState: store.CanaryActive}))
	must(ps.Set("web/done", store.PinRecord{Ref: "x:1", IndexDigest: "sha256:ghi", CanaryState: store.CanaryPromoted}))

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := newStateServer(t, &StateHandler{Store: st, Pins: ps})
	resp, err := http.Get(srv.URL + "/api/v1/candidates")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var got []candidateView
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d candidates, want 2 (promoted terminal omitted)", len(got))
	}
	if got[0].Key != "web/app" || got[0].CanaryState != store.CanaryCandidate {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Key != "web/canary" || got[1].CanaryState != store.CanaryActive {
		t.Errorf("second = %+v", got[1])
	}
}

func TestListCandidates_RouteOmittedWithoutPins(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := newStateServer(t, &StateHandler{Store: st})
	resp, err := http.Get(srv.URL + "/api/v1/candidates")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (route omitted when Pins is nil)", resp.StatusCode)
	}
}

func TestListCandidates_ReviewPrefilled(t *testing.T) {
	ps := store.OpenPinStore(t.TempDir())
	if err := ps.Set("web/app", store.PinRecord{
		Ref: "registry.example.com/acme/app:1.2.4", IndexDigest: "sha256:abc", CanaryState: store.CanaryCandidate,
		Review: &store.PinReview{
			Signature: store.ReviewSignatureVerified, SignatureDetail: "ci@example.com",
			Scan: store.ReviewScanVulnerable, BlockingVulns: 2, HighestSeverity: "high",
			Changelog: "https://example.com/acme/app/releases/tag/1.2.4", ChangelogText: "Fixes a crash.",
			Decision: "warn", GatedAt: "2026-01-02T03:04:05Z",
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Legacy / unscanned entry: no review recorded at all.
	if err := ps.Set("web/old", store.PinRecord{Ref: "redis:7", IndexDigest: "sha256:def", CanaryState: store.CanaryCandidate}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := newStateServer(t, &StateHandler{Store: st, Pins: ps})
	resp, err := http.Get(srv.URL + "/api/v1/candidates")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Fatalf("got %d candidates", len(raw))
	}
	app := raw[0]["review"].(map[string]any)
	if app["signature"] != "verified" || app["scan"] != "vulnerable" || app["changelog"] != "https://example.com/acme/app/releases/tag/1.2.4" {
		t.Errorf("new-tag candidate review = %v", app)
	}
	if app["blocking_vulns"].(float64) != 2 || app["changelog_text"] != "Fixes a crash." || app["gated_at"] == "" {
		t.Errorf("review detail missing: %v", app)
	}
	old := raw[1]["review"].(map[string]any)
	if old["scan"] != "not scanned" || old["signature"] != "unknown" || old["changelog"] != "none recorded" {
		t.Errorf("unscanned candidate must say so, got %v", old)
	}
}

func TestListCandidates_CleanScanNamesItsThreshold(t *testing.T) {
	ps := store.OpenPinStore(t.TempDir())
	if err := ps.Set("web/app", store.PinRecord{Ref: "registry.example.com/acme/app:1.2.4", IndexDigest: "sha256:abc", CanaryState: store.CanaryCandidate,
		Review: &store.PinReview{Signature: store.ReviewSignatureVerified, Scan: store.ReviewScanClean, BlockThreshold: "critical", BelowThreshold: 4}}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := newStateServer(t, &StateHandler{Store: st, Pins: ps})
	resp, err := http.Get(srv.URL + "/api/v1/candidates")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil || len(raw) != 1 {
		t.Fatalf("decode: %v (%d)", err, len(raw))
	}
	if got := raw[0]["review"].(map[string]any)["scan"]; got != "passed (none at or above critical); 4 below it" {
		t.Fatalf("scan = %v", got)
	}
}
