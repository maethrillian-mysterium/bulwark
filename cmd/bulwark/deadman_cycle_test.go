package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func res(name string, err error) scanner.Result {
	return scanner.Result{Container: docker.Container{Name: name}, Err: err}
}

// Review H2: the dead-man ping must follow the cycle's health, not just
// whether the container list could be read.
func TestWithDeadman_CycleHealth(t *testing.T) {
	boom := errors.New("registry unreachable")
	cases := []struct {
		name     string
		cycle    scanCycleResult
		scanErr  error
		failURL  bool
		wantOK   int32
		wantFail int32
	}{
		{name: "healthy", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil), res("b", nil)}}, failURL: true, wantOK: 1},
		{name: "partial registry errors stay healthy", cycle: scanCycleResult{Results: []scanner.Result{res("a", boom), res("b", nil)}}, failURL: true, wantOK: 1},
		{name: "skipped results do not count", cycle: scanCycleResult{Results: []scanner.Result{{Skipped: true}, res("b", nil)}}, failURL: true, wantOK: 1},
		{name: "empty host is healthy", cycle: scanCycleResult{}, failURL: true, wantOK: 1},
		{name: "every container errored", cycle: scanCycleResult{Results: []scanner.Result{res("a", boom), res("b", boom)}}, failURL: true, wantFail: 1},
		{name: "rollback_failed", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Applies: map[string]applyOutcome{"a": {Outcome: updater.OutcomeRollbackFailed, Err: boom}}}, failURL: true, wantFail: 1},
		{name: "stop_failed_restored", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Applies: map[string]applyOutcome{"a": {Outcome: updater.OutcomeStopFailedRestored, Err: boom}}}, failURL: true, wantFail: 1},
		{name: "good rollback is healthy", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Applies: map[string]applyOutcome{"a": {RolledBack: true, Err: boom}}}, failURL: true, wantOK: 1},
		{name: "scan not recorded", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, RecordErr: boom}, failURL: true, wantFail: 1},
		{name: "all channels failed", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Sent: 1, Err: boom, Undelivered: []int{0}}, {Notifier: "y", Sent: 1, Err: boom, Undelivered: []int{0}}}}, failURL: true, wantFail: 1},
		{name: "undelivered failure event", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{Action: types.ActionRolledBack}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Sent: 1, Err: boom, Undelivered: []int{0}}}}, failURL: true, wantFail: 1},
		{name: "one channel delivered", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Sent: 1, Err: boom, Undelivered: []int{0}}, {Notifier: "y", Sent: 1, Delivered: []int{0}}}}, failURL: true, wantOK: 1},
		{name: "retry on the dead channel failed again", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{OnlyChannels: []string{"x"}}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Sent: 1, Err: boom, Undelivered: []int{0}}}}, failURL: true, wantOK: 1},
		{name: "only channel delivered part", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{}, {}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Sent: 2, Err: boom, Delivered: []int{1}, Undelivered: []int{0}}}}, failURL: true, wantOK: 1},
		{name: "alarm lost while a routine alert arrived", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{}, {Action: types.ActionRolledBack}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Sent: 2, Err: boom, Delivered: []int{0}, Undelivered: []int{1}}}}, failURL: true, wantFail: 1},
		{name: "channels filtered everything", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{}}, Dispatch: []notifier.DispatchResult{{Notifier: "x", Skipped: 1}}}, failURL: true, wantOK: 1},
		{name: "no notifiers configured", cycle: scanCycleResult{Results: []scanner.Result{res("a", nil)}, Dispatched: []notifier.Event{{}}}, failURL: true, wantOK: 1},
		{name: "listing failed", scanErr: boom, failURL: true, wantFail: 1},
		{name: "broken cycle without fail_url sends nothing", cycle: scanCycleResult{Results: []scanner.Result{res("a", boom)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ok, fail int32
			okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { atomic.AddInt32(&ok, 1) }))
			defer okSrv.Close()
			failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { atomic.AddInt32(&fail, 1) }))
			defer failSrv.Close()
			failURL := ""
			if tc.failURL {
				failURL = failSrv.URL + "/fail"
			}
			dm, err := notifier.NewDeadman(okSrv.URL+"/ok", failURL, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			job := func(context.Context, *api.ScanFilter) error { return cycleHealthError(tc.cycle, tc.scanErr) }
			_ = withDeadman(job, dm)(context.Background(), nil)
			if got := atomic.LoadInt32(&ok); got != tc.wantOK {
				t.Errorf("success pings = %d, want %d", got, tc.wantOK)
			}
			if got := atomic.LoadInt32(&fail); got != tc.wantFail {
				t.Errorf("fail pings = %d, want %d", got, tc.wantFail)
			}
		})
	}
}

func TestWithDeadman_NilIsNoop(t *testing.T) {
	want := errors.New("x")
	if got := withDeadman(func(context.Context, *api.ScanFilter) error { return want }, nil)(context.Background(), nil); got != want {
		t.Fatalf("error must pass through, got %v", got)
	}
}
