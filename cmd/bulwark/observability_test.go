package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func metricsBody(m *api.Metrics) string {
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	return w.Body.String()
}

func TestScanCLI_EmitsScanRecordedAudit(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deps, _ := minimalScanFixture(t, st, time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC))
	var stdout, stderr strings.Builder
	if err := cmdScanWith([]string{"--no-fetch-notes", "--no-color"}, &stdout, &stderr, deps); err != nil {
		t.Fatalf("scan: %v", err)
	}
	events, _ := st.ReadAudit(0)
	var got []store.AuditEvent
	for _, e := range events {
		if e.Action == store.ActionScanRecorded {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		t.Fatalf("scan.recorded events = %d, want exactly 1 (all: %+v)", len(got), events)
	}
	for _, want := range []string{"errored=false", "containers=1", "pending=1", "duration_ms="} {
		if !strings.Contains(got[0].Detail, want) {
			t.Errorf("detail %q missing %q", got[0].Detail, want)
		}
	}
}

func TestScanAuditDetail_CountsByClassification(t *testing.T) {
	mk := func(l types.RiskLevel, err error, skipped bool) scanner.Result {
		r := scanner.Result{Err: err, Skipped: skipped, Assessment: &types.RiskAssessment{Level: l}, LocalDigest: "a", RegistryDigest: "b"}
		return r
	}
	res := scanCycleResult{
		Results:  []scanner.Result{mk(types.RiskSafe, nil, false), mk(types.RiskBreaking, nil, false), mk(types.RiskSafe, errors.New("registry down"), false), mk(types.RiskSafe, nil, true)},
		Dispatch: []notifier.DispatchResult{{Notifier: "a", Err: errors.New("boom")}, {Notifier: "b"}},
	}
	got := scanAuditDetail(res)
	for _, want := range []string{"errored=true", "containers=4", "skipped=1", "scan_errors=1", "dispatch_errors=1"} {
		if !strings.Contains(got, want) {
			t.Errorf("detail %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "registry down") {
		t.Errorf("detail must not carry error text: %q", got)
	}
}

func TestCountDispatch_LabelsByKindNotName(t *testing.T) {
	slack, err := notifier.NewSlack("https://hooks.example.invalid/x", "", types.RiskSafe, "my-private-channel")
	if err != nil {
		t.Fatal(err)
	}
	d := notifier.NewDispatcher([]notifier.Notifier{slack}, nil, time.Second)
	m := api.NewMetrics()
	countDispatch(m, d, []notifier.DispatchResult{{Notifier: "my-private-channel", Sent: 2, Err: errors.New("x")}})
	countDispatch(m, d, []notifier.DispatchResult{{Notifier: "my-private-channel", Sent: 0}}) // filtered: not an attempt
	body := metricsBody(m)
	for _, want := range []string{`bulwark_dispatch_total{channel="slack"} 1`, `bulwark_dispatch_errors_total{channel="slack"} 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "my-private-channel") {
		t.Errorf("channel name leaked into labels:\n%s", body)
	}
}

func TestApply_CountsOutcomeMetric(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	m := api.NewMetrics()
	r := u10eResult(types.RiskSafe)
	approveAt(t, st, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Hour))
	applyEligibleUpdates(context.Background(), []scanner.Result{r}, u10eUpdater(u10eStub(docker.HealthHealthy)), st, nil, quietLogger(), scanGate(), m, nil)
	if body := metricsBody(m); !strings.Contains(body, `bulwark_apply_total{outcome="success"} 1`) {
		t.Errorf("success not counted:\n%s", body)
	}
	m = api.NewMetrics()
	st2, _ := store.Open(t.TempDir())
	approveAt(t, st2, "sonarr", u10eDigest, time.Now().UTC().Add(-time.Hour))
	applyEligibleUpdates(context.Background(), []scanner.Result{r}, u10eUpdater(u10eStub(docker.HealthUnhealthy)), st2, nil, quietLogger(), scanGate(), m, nil)
	if body := metricsBody(m); !strings.Contains(body, `bulwark_apply_total{outcome="rolled_back"} 1`) {
		t.Errorf("rollback not counted:\n%s", body)
	}
}

type listerFunc func() []docker.Container

func (f listerFunc) ListContainers(context.Context, bool) ([]docker.Container, error) {
	return f(), nil
}

func TestStartupRecovery_AuditsAndCountsOutcome(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	m := api.NewMetrics()
	stub := u10eStub(docker.HealthHealthy)
	upd := u10eUpdater(stub)
	left := docker.Container{ID: "left-id", Name: "sonarr" + updater.PreservedSuffix, Image: "img:1", State: "exited"}
	stub.running = []docker.Container{left}
	recs, rerr := runStartupRecovery(context.Background(), upd, nil, st, nil, nil, m, quietLogger())
	if rerr != nil {
		t.Fatalf("recovery: %v", rerr)
	}
	if len(recs) != 1 {
		t.Fatalf("recoveries = %d, want 1", len(recs))
	}
	events, _ := st.ReadAudit(0)
	if len(events) != 1 || events[0].Action != store.ActionAppliedFailed || events[0].Container != "sonarr" || !strings.HasPrefix(events[0].Detail, "Startup recovery:") {
		t.Fatalf("recovery audit = %+v", events)
	}
	if body := metricsBody(m); !strings.Contains(body, `bulwark_apply_total{outcome="failed"} 1`) {
		t.Errorf("recovery outcome not counted:\n%s", body)
	}
}
