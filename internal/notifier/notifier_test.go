package notifier

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// fakeNotifier is a programmable Notifier for Dispatcher tests.
type fakeNotifier struct {
	name    string
	min     types.RiskLevel
	err     error
	gotMu   sync.Mutex
	gotEvts []Event
	calls   int32
	delay   time.Duration
}

func (f *fakeNotifier) Name() string              { return f.name }
func (f *fakeNotifier) MinLevel() types.RiskLevel { return f.min }
func (f *fakeNotifier) Notify(ctx context.Context, events []Event) error {
	atomic.AddInt32(&f.calls, 1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.gotMu.Lock()
	defer f.gotMu.Unlock()
	f.gotEvts = append(f.gotEvts, events...)
	return f.err
}

func TestDispatcher_FiltersBelowMinLevel(t *testing.T) {
	a := &fakeNotifier{name: "low", min: types.RiskSafe}
	b := &fakeNotifier{name: "review-and-up", min: types.RiskReview}
	c := &fakeNotifier{name: "breaking-only", min: types.RiskBreaking}
	d := NewDispatcher([]Notifier{a, b, c}, nil, 0)

	events := []Event{
		{Container: "x", Risk: types.RiskSafe},
		{Container: "y", Risk: types.RiskReview},
		{Container: "z", Risk: types.RiskBreaking},
	}
	results := d.Dispatch(context.Background(), events)
	if len(results) != 3 {
		t.Fatalf("len(results) = %d", len(results))
	}
	if results[0].Sent != 3 || results[0].Skipped != 0 {
		t.Errorf("low-threshold: sent=%d skipped=%d, want 3/0", results[0].Sent, results[0].Skipped)
	}
	if results[1].Sent != 2 || results[1].Skipped != 1 {
		t.Errorf("review-threshold: sent=%d skipped=%d, want 2/1", results[1].Sent, results[1].Skipped)
	}
	if results[2].Sent != 1 || results[2].Skipped != 2 {
		t.Errorf("breaking-threshold: sent=%d skipped=%d, want 1/2", results[2].Sent, results[2].Skipped)
	}
}

func TestDispatcher_SkipsHTTPCallWhenNothingToSend(t *testing.T) {
	n := &fakeNotifier{name: "high-bar", min: types.RiskBreaking}
	d := NewDispatcher([]Notifier{n}, nil, 0)
	results := d.Dispatch(context.Background(), []Event{
		{Container: "x", Risk: types.RiskSafe},
	})
	if results[0].Sent != 0 {
		t.Errorf("Sent = %d, want 0", results[0].Sent)
	}
	if atomic.LoadInt32(&n.calls) != 0 {
		t.Errorf("Notify called %d times despite empty filtered set", n.calls)
	}
}

func TestDispatcher_SyntheticBypassesMinLevel(t *testing.T) {
	n := &fakeNotifier{name: "high-bar", min: types.RiskBreaking}
	d := NewDispatcher([]Notifier{n}, nil, 0)
	results := d.Dispatch(context.Background(), []Event{
		{Container: "test", Risk: types.RiskSafe, Synthetic: true},
	})
	if results[0].Sent != 1 {
		t.Errorf("Sent = %d, want 1 (synthetic bypasses MinLevel)", results[0].Sent)
	}
	if atomic.LoadInt32(&n.calls) != 1 {
		t.Errorf("Notify called %d times, want 1", n.calls)
	}
}

func TestDispatcher_PerChannelErrorIsolation(t *testing.T) {
	good := &fakeNotifier{name: "ok", min: types.RiskSafe}
	bad := &fakeNotifier{name: "broken", min: types.RiskSafe, err: errors.New("kaboom")}
	d := NewDispatcher([]Notifier{good, bad}, nil, 0)
	results := d.Dispatch(context.Background(), []Event{
		{Container: "x", Risk: types.RiskReview},
	})
	if !results[0].Ok() {
		t.Errorf("good channel should be Ok, got err=%v", results[0].Err)
	}
	if results[1].Ok() {
		t.Error("bad channel should report Err")
	}
	if atomic.LoadInt32(&good.calls) != 1 || atomic.LoadInt32(&bad.calls) != 1 {
		t.Errorf("expected both channels invoked once: good=%d bad=%d", good.calls, bad.calls)
	}
}

func TestDispatcher_TimeoutEnforced(t *testing.T) {
	slow := &fakeNotifier{name: "slow", min: types.RiskSafe, delay: 100 * time.Millisecond}
	d := NewDispatcher([]Notifier{slow}, nil, 10*time.Millisecond)
	results := d.Dispatch(context.Background(), []Event{
		{Container: "x", Risk: types.RiskReview},
	})
	if results[0].Err == nil {
		t.Fatal("expected timeout error")
	}
	if !errors.Is(results[0].Err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want DeadlineExceeded", results[0].Err)
	}
}

func TestDispatcher_NilSafe(t *testing.T) {
	var d *Dispatcher
	if got := d.Dispatch(context.Background(), nil); got != nil {
		t.Errorf("nil dispatcher should return nil, got %+v", got)
	}
	d2 := NewDispatcher(nil, nil, 0)
	if got := d2.Dispatch(context.Background(), []Event{{}}); got != nil {
		t.Errorf("dispatcher with no notifiers should return nil, got %+v", got)
	}
}

func TestTitleFor_VariesByRiskAndAction(t *testing.T) {
	cases := []struct {
		name string
		e    Event
		want string
	}{
		{"breaking", Event{Container: "x", Risk: types.RiskBreaking}, "BREAKING update blocked: x"},
		{"review", Event{Container: "x", Risk: types.RiskReview}, "Review needed: x"},
		{"safe", Event{Container: "x", Risk: types.RiskSafe}, "Update available: x"},
		{"action-rollback-overrides-risk", Event{Container: "x", Risk: types.RiskSafe, Action: types.ActionRolledBack}, "ROLLBACK: x"},
		{"synthetic-prefixed", Event{Container: "x", Risk: types.RiskSafe, Synthetic: true}, "[test] Update available: x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := titleFor(tc.e); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEvent_IsFailure(t *testing.T) {
	cases := []struct {
		name string
		e    Event
		want bool
	}{
		{"rolled back", Event{Action: types.ActionRolledBack, Risk: types.RiskSafe}, true},
		{"apply failed", Event{Action: types.ActionFailed, Risk: types.RiskSafe}, true},
		{"trust-gate blocked SAFE", Event{Action: types.ActionBlocked, Risk: types.RiskSafe}, true},
		{"trust-gate blocked REVIEW", Event{Action: types.ActionBlocked, Risk: types.RiskReview}, true},
		{"BREAKING classification is not a failure", Event{Action: types.ActionBlocked, Risk: types.RiskBreaking}, false},
		{"auto-updated", Event{Action: types.ActionAutoUpdated, Risk: types.RiskSafe}, false},
		{"needs review", Event{Action: types.ActionNeedsReview, Risk: types.RiskSafe}, false},
		{"stack skipped", Event{Action: types.ActionStackSkipped, Risk: types.RiskSafe}, false},
	}
	for _, tc := range cases {
		if got := tc.e.IsFailure(); got != tc.want {
			t.Errorf("%s: IsFailure() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDispatcher_FailureBypassesMinLevel(t *testing.T) {
	n := &fakeNotifier{name: "review-only", min: types.RiskReview}
	d := NewDispatcher([]Notifier{n}, nil, 0)
	events := []Event{
		{Container: "failed", Risk: types.RiskSafe, Action: types.ActionFailed},
		{Container: "rolledback", Risk: types.RiskSafe, Action: types.ActionRolledBack},
		{Container: "gate", Risk: types.RiskSafe, Action: types.ActionBlocked},
		{Container: "routine", Risk: types.RiskSafe, Action: types.ActionAutoUpdated},
	}
	res := d.Dispatch(context.Background(), events)
	if res[0].Sent != 3 || res[0].Skipped != 1 {
		t.Fatalf("sent=%d skipped=%d, want 3/1 (routine SAFE must still be filtered)", res[0].Sent, res[0].Skipped)
	}
	for _, e := range n.gotEvts {
		if e.Container == "routine" {
			t.Errorf("routine SAFE success leaked past min_level")
		}
	}
}

func TestTitleFor_TrustGateBlockNotCalledBreaking(t *testing.T) {
	got := titleFor(Event{Container: "web", Risk: types.RiskSafe, Action: types.ActionBlocked})
	if strings.Contains(got, "BREAKING") {
		t.Errorf("trust-gate block title %q must not say BREAKING", got)
	}
	if !strings.Contains(got, "held, not applied") {
		t.Errorf("title %q should say the update was held and not applied", got)
	}
	if f := titleFor(Event{Container: "web", Risk: types.RiskSafe, Action: types.ActionFailed}); !strings.Contains(f, "FAILED") {
		t.Errorf("failed title %q", f)
	}
}

func TestFailureReason_ScrubsAndTruncates(t *testing.T) {
	if FailureReason(nil) != "" {
		t.Error("nil error should give empty reason")
	}
	err := errors.New("pull: GET https://u:hunter2@example.com/v2/x?token=abc123&x=1 failed\npassword=s3cret")
	got := FailureReason(err)
	for _, bad := range []string{"hunter2", "abc123", "s3cret", "\n"} {
		if strings.Contains(got, bad) {
			t.Errorf("reason %q leaks/contains %q", got, bad)
		}
	}
	long := FailureReason(errors.New(strings.Repeat("x", 1000)))
	if len(long) > 320 {
		t.Errorf("reason not truncated: %d", len(long))
	}
}

func TestFailureReason_MasksSecretForms(t *testing.T) {
	cases := []struct {
		name, in string
		leaks    []string
	}{
		{"access_token", "denied access_token=SECRETVAL1 now", []string{"SECRETVAL1"}},
		{"client_secret", "client_secret=SECRETVAL2", []string{"SECRETVAL2"}},
		{"env password", "REGISTRY_PASSWORD=SECRETVAL3 bad", []string{"SECRETVAL3"}},
		{"bearer", "Authorization: Bearer SECRETVAL4", []string{"SECRETVAL4"}},
		{"basic", "Authorization: Basic SECRETVAL5", []string{"SECRETVAL5"}},
		{"json password", `body {"password":"SECRETVAL6","user":"x"}`, []string{"SECRETVAL6"}},
		{"x-api-key", "x-api-key: SECRETVAL7", []string{"SECRETVAL7"}},
		{"amz signature", "X-Amz-Signature=SECRETVAL8", []string{"SECRETVAL8"}},
		{"userinfo with at", "GET https://user:p" + "@ss" + "@registry.example.com/v2/ failed", []string{"p" + "@ss", "ss" + "@", "user:"}},
		{"token scheme", "Authorization: Token SECRETVAL10", []string{"SECRETVAL10"}},
		{"proxy digest", `Proxy-Authorization: Digest username="u", response="SECRETVAL11"`, []string{"SECRETVAL11"}},
		{"single quoted", "token='SECRETVAL12' failed", []string{"SECRETVAL12"}},
		{"cookie", "Cookie: session=SECRETVAL13; other=SECRETVAL13b", []string{"SECRETVAL13", "SECRETVAL13b"}},
		{"set-cookie", "Set-Cookie: sid=SECRETVAL14; Path=/", []string{"SECRETVAL14"}},
		{"x-registry-auth", "X-Registry-Auth: SECRETVAL14b", []string{"SECRETVAL14b"}},
		{"docker -p", "docker login -u u -p SECRETVAL15 registry.example.com", []string{"SECRETVAL15"}},
		{"--password", "docker login --password SECRETVAL16", []string{"SECRETVAL16"}},
		{"password space", "login failed password SECRETVAL17", []string{"SECRETVAL17"}},
		{"refresh_token", "refresh_token=SECRETVAL18", []string{"SECRETVAL18"}},
		{"api_key", "api_key=" + "SECRETVAL19 apikey=" + "SECRETVAL20", []string{"SECRETVAL19", "SECRETVAL20"}},
		{"env token", "GITHUB_TOKEN=SECRETVAL21", []string{"SECRETVAL21"}},
		{"query token", "GET https://registry.example.com/v2/?token=SECRETVAL9&foo=bar", []string{"SECRETVAL9"}},
		{"identitytoken json", `{"identitytoken":"SECRETVAL22"}`, []string{"SECRETVAL22"}},
		{"passphrase", "cosign passphrase=SECRETVAL23", []string{"SECRETVAL23"}},
		{"sas sig", "GET https://blob.example.com/x?sv=1&sig=SECRETVAL24&se=2", []string{"SECRETVAL24"}},
	}
	for _, c := range cases {
		got := FailureReason(errors.New(c.in))
		for _, l := range c.leaks {
			if strings.Contains(got, l) {
				t.Errorf("%s: %q leaks %q", c.name, got, l)
			}
		}
	}
	if got := FailureReason(errors.New("GET https://registry.example.com/v2/?token=ZZ&foo=bar")); !strings.Contains(got, "foo=bar") || !strings.Contains(got, "registry.example.com") {
		t.Errorf("non-secret query text lost: %q", got)
	}
	for _, keep := range []string{"pull registry.example.com/app:1.2 failed", "context deadline exceeded",
		"unauthorized: authentication required",
		"unauthorized: incorrect username or password",
		"failed to authorize: failed to fetch oauth token: unexpected status: 401 Unauthorized",
		"health check failed: monkey: exit 1",
		"verify: key: /etc/bulwark/cosign.pub not found",
		"tests passed: 3",
		"denied: requested access to the resource is denied",
		"manifest unknown"} {
		if got := FailureReason(errors.New(keep)); got != keep {
			t.Errorf("benign text altered: %q -> %q", keep, got)
		}
	}
}

func TestFailureStyling_AllChannels(t *testing.T) {
	for _, e := range []Event{
		{Container: "web", Risk: types.RiskSafe, Action: types.ActionFailed},
		{Container: "web", Risk: types.RiskSafe, Action: types.ActionRolledBack},
		{Container: "web", Risk: types.RiskSafe, Action: types.ActionBlocked},
	} {
		if p := ntfyPriorityFor(e); p < 4 {
			t.Errorf("ntfy priority %d for %v", p, e.Action)
		}
		if tg := ntfyTagsFor(e); len(tg) != 1 || (tg[0] != "warning" && tg[0] != "rotating_light") {
			t.Errorf("ntfy tags %v for %v", tg, e.Action)
		}
		if embedFor(e)["color"] != colorBreaking {
			t.Errorf("discord colour for %v", e.Action)
		}
		if got := fmt.Sprint(teamsAttachment(e)); !strings.Contains(got, "attention") || strings.Contains(got, "good") {
			t.Errorf("teams attachment styling for %v: %s", e.Action, got)
		}
		cap := &capturedMail{}
		sn, err := NewSMTP(config.SMTPConfig{Host: "smtp.example.com", Port: 587, From: "b@example.com", To: []string{"a@example.com"}}, types.RiskSafe, "")
		if err != nil {
			t.Fatal(err)
		}
		sn.Send = captureSend(cap)
		if err := sn.Notify(context.Background(), []Event{e}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(cap.Message, "#c0392b") {
			t.Errorf("smtp message for %v lacks alert colour", e.Action)
		}
		sl, err := NewSlack("https://hooks.example.com/x", "", types.RiskSafe, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(sl.payload([]Event{e})); strings.Contains(got, "SAFE") || !strings.Contains(got, "BREAKING") {
			t.Errorf("slack badge for %v: %s", e.Action, got)
		}
	}
	ok := Event{Risk: types.RiskSafe, Action: types.ActionAutoUpdated}
	if embedFor(ok)["color"] != colorSafe {
		t.Error("routine success must keep risk colour")
	}
}

func TestFailureReason_TruncatesOnRuneBoundary(t *testing.T) {
	got := FailureReason(errors.New(strings.Repeat("a", 299) + strings.Repeat("é", 10)))
	if !utf8.ValidString(got) {
		t.Errorf("truncated reason is not valid UTF-8: %q", got)
	}
}
