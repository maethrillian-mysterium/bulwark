package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// A container whose running digest is unknown must read as unknown on every
// surface, never as "no update" or "current".
func TestUnknownDigest_NeverReadsAsNoUpdate(t *testing.T) {
	unknown := scanner.Result{
		Container:      docker.Container{ID: "u1", Name: "mystery", Image: "nginx:1.27.0"},
		RegistryDigest: "sha256:new",
		Assessment:     &types.RiskAssessment{Level: types.RiskReview, Rationale: scanner.UnknownDigestReason},
	}
	current := scanner.Result{
		Container:   docker.Container{ID: "c1", Name: "fresh", Image: "ghcr.io/owner/app:1.0.0"},
		LocalDigest: "sha256:same", RegistryDigest: "sha256:same",
		Assessment: &types.RiskAssessment{Level: types.RiskSafe},
	}
	results := []scanner.Result{current, unknown}

	var text bytes.Buffer
	if err := writeScanText(&text, results, false); err != nil {
		t.Fatal(err)
	}
	mystery, rest, _ := strings.Cut(text.String(), "fresh")
	if !strings.Contains(mystery, "UNKNOWN") || strings.Contains(mystery, "no update") {
		t.Errorf("unknown row must come first and read UNKNOWN:\n%s", text.String())
	}
	if !strings.Contains(rest, "no update") || !strings.Contains(rest, "1 unknown.") {
		t.Errorf("current row or summary wrong:\n%s", text.String())
	}

	var js bytes.Buffer
	if err := writeScanJSON(&js, results, nil); err != nil {
		t.Fatal(err)
	}
	var rows []jsonResult
	if err := json.Unmarshal(js.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if rows[0].UpdateUnknown || !rows[1].UpdateUnknown || rows[1].UpdateAvailable {
		t.Errorf("json update_unknown wrong: %+v", rows)
	}

	rec := buildScanRecord(results, nil, time.Now(), time.Now())
	if rec.Summary.Unknown != 1 || rec.Summary.Pending != 0 {
		t.Errorf("summary = %+v, want 1 unknown, 0 pending", rec.Summary)
	}
	if s, _ := historyStatusFor(rec.Results[1]); s != "UNKNOWN" {
		t.Errorf("history status = %q, want UNKNOWN", s)
	}
	if s, _ := historyStatusFor(rec.Results[0]); s != "current" {
		t.Errorf("history status = %q, want current", s)
	}
	// A row written by an older version carries no marker beyond the gap itself.
	if s, _ := historyStatusFor(store.ScanResultRecord{RegistryDigest: "sha256:new"}); s != "UNKNOWN" {
		t.Errorf("old history row status = %q, want UNKNOWN", s)
	}
	if d := scanAuditDetail(scanCycleResult{Results: results}); !strings.Contains(d, "unknown=1") || !strings.Contains(d, "pending=0") {
		t.Errorf("audit detail = %q", d)
	}
	if ev := notifier.EventsFromScan(results, time.Now()); len(ev) != 0 {
		t.Errorf("unknown is not an update: got %d events", len(ev))
	}
}
