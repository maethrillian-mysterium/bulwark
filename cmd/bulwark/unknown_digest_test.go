package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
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

func TestScanCompletionDetail_NamesUnknown(t *testing.T) {
	res := scanCycleResult{Results: []scanner.Result{{RegistryDigest: "sha256:new"}}}
	if got := scanCompletionDetail(res); !strings.Contains(got, "1 unknown") {
		t.Errorf("detail = %q, must not read as all clear", got)
	}
}

// A held container that is recreated by image ID (an emergency rollback) must
// keep holding its stack: it has no tag, so nothing re-judged it.
func TestContainerCreatedFromImageID_KeepsItsStackHeld(t *testing.T) {
	st := openStore(t)
	results, stub := stackFixture(nil)
	pinResults(t, st, results)
	applyEligibleUpdates(context.Background(), results, &updater.Updater{Docker: stub, Logger: quietLogger()}, st, nil, quietLogger(), vulnGate("app"), api.NewMetrics(), nil)

	id := "sha256:" + strings.Repeat("ab", 32)
	fd := &fakeDocker{containers: []docker.Container{{ID: "app-id2", Name: "app", Image: id, ImageID: id, Labels: map[string]string{"com.docker.compose.project": "media"}}}}
	sc := &scanner.Scanner{Docker: byIDDocker{fd, id}, Registry: &fakeRegistry{}, Classifier: classifier.New(classifier.DefaultConfig())}
	scanned, err := sc.Scan(context.Background(), false)
	if err != nil || len(scanned) != 1 {
		t.Fatal(err)
	}
	results2, stub2 := stackFixture(nil)
	results2[0] = scanned[0]
	out := applyEligibleUpdates(context.Background(), results2, &updater.Updater{Docker: stub2, Logger: quietLogger()}, st, nil, quietLogger(), scanGate(), api.NewMetrics(), nil)
	if oc := out["db"]; !oc.StackSkipped {
		t.Errorf("db must stay stack-skipped, got %+v", oc)
	}
}

type byIDDocker struct {
	*fakeDocker
	image string
}

func (d byIDDocker) InspectContainer(context.Context, string) (*docker.ContainerInspect, error) {
	return &docker.ContainerInspect{ImageRef: d.image}, nil
}
