package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func pending(n int) []Event {
	out := make([]Event, n)
	for i := range out {
		out[i] = Event{Container: fmt.Sprintf("app-%02d", i), Image: "example.com/app", From: "1.0", To: "1.1",
			Risk: types.RiskReview, Action: types.ActionNeedsReview}
	}
	return out
}

func TestPlanMessages_FewWaitingStaySeparate(t *testing.T) {
	if got := planMessages(pending(groupThreshold), 3900); len(got) != groupThreshold || got[0].grouped() {
		t.Fatalf("got %d messages, want %d single ones", len(got), groupThreshold)
	}
	if got := planMessages(pending(60), 0); len(got) != 60 {
		t.Fatalf("maxBody 0 must not group: got %d messages", len(got))
	}
}

// Alarms and outcomes are never folded into the list, and alarms go first.
func TestPlanMessages_OnlyWaitingIsGrouped(t *testing.T) {
	events := pending(60)
	events[7].Action, events[7].Risk = types.ActionAutoUpdated, types.RiskSafe
	events[30].Action = types.ActionRolledBack
	events[31].Action = types.ActionFailed
	events[32].Action, events[32].Risk = types.ActionBlocked, types.RiskSafe // trust-gate hold
	events[40].Synthetic = true
	events[59].Risk, events[59].Action = types.RiskBreaking, types.ActionBlocked

	got := planMessages(events, 8000)
	if len(got) != 6 {
		t.Fatalf("got %d messages, want 5 single and 1 list", len(got))
	}
	for i, want := range []int{30, 31, 32, 7, 40} {
		if got[i].grouped() || got[i].Events[0] != want {
			t.Errorf("message %d = %+v, want event %d alone", i, got[i].Events, want)
		}
	}
	list := got[5]
	if list.Title != "55 updates waiting: 1 breaking, 54 review" {
		t.Errorf("title = %q", list.Title)
	}
	if !strings.HasPrefix(list.Body, "BREAKING: app-59: 1.0 → 1.1\n") {
		t.Errorf("the riskiest update must lead: %q", list.Body[:60])
	}
	if list.Event.Risk != types.RiskBreaking || list.Event.IsFailure() {
		t.Errorf("list must be styled as breaking, not as a failure: %+v", list.Event)
	}
}

func TestPlanMessages_LongListIsSplitNotCut(t *testing.T) {
	events := pending(200)
	events[3].Container = strings.Repeat("é", 4000)
	got := planMessages(events, 1024)
	if len(got) < 2 {
		t.Fatalf("got %d messages, want several", len(got))
	}
	seen := map[int]bool{}
	for i, m := range got {
		if len(m.Body) > 1024 {
			t.Errorf("part %d has %d bytes", i, len(m.Body))
		}
		if want := fmt.Sprintf("(%d/%d)", i+1, len(got)); !strings.HasSuffix(m.Title, want) {
			t.Errorf("title %q lacks %s", m.Title, want)
		}
		for _, idx := range m.Events {
			if seen[idx] {
				t.Errorf("event %d listed twice", idx)
			}
			seen[idx] = true
			if idx != 3 && !strings.Contains(m.Body, events[idx].Container+":") {
				t.Errorf("part %d does not name %s", i, events[idx].Container)
			}
		}
	}
	if len(seen) != len(events) {
		t.Errorf("%d of %d updates listed", len(seen), len(events))
	}
}

func TestGroupLine_SameTagSaysNewBuild(t *testing.T) {
	e := Event{Container: "db", From: "16", To: "16", Risk: types.RiskReview}
	if got := groupLine(e); !strings.HasSuffix(got, ": db: 16, new build") {
		t.Errorf("got %q", got)
	}
}

// Every channel people read sends 60 waiting updates in a few requests, and
// alarms in requests of their own ahead of them.
func TestChannels_ManyWaitingUpdates(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	channels := map[string]Notifier{
		"slack":   &SlackNotifier{HTTPClient: srv.Client(), WebhookURL: srv.URL, channelName: "slack"},
		"discord": &DiscordNotifier{HTTPClient: srv.Client(), WebhookURL: srv.URL, channelName: "discord"},
		"teams":   &TeamsNotifier{HTTPClient: srv.Client(), WebhookURL: srv.URL, channelName: "teams"},
	}
	ntfy, err := NewNtfy(srv.URL, "topic", "", types.RiskSafe, "ntfy")
	if err != nil {
		t.Fatal(err)
	}
	channels["ntfy"] = ntfy
	events := pending(60)
	events[59].Action, events[59].Container = types.ActionRolledBack, "rolled"

	for name, n := range channels {
		bodies = nil
		r := NewDispatcher([]Notifier{n}, nil, 0).Dispatch(context.Background(), events)[0]
		if !r.Ok() || len(r.Delivered) != 60 || len(r.Undelivered) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
		if len(bodies) < 2 || len(bodies) > 4 {
			t.Errorf("%s: %d requests for 60 events", name, len(bodies))
			continue
		}
		if !strings.Contains(bodies[0], "rolled") || strings.Contains(bodies[0], "app-") {
			t.Errorf("%s: the rollback must go out first and alone: %.200s", name, bodies[0])
		}
		all := strings.Join(bodies[1:], "")
		for _, e := range events[:59] {
			if !strings.Contains(all, e.Container+":") {
				t.Errorf("%s: %s is not named", name, e.Container)
			}
		}
	}
}

// Slack refuses more than 50 blocks, so many alarms take several requests.
func TestSlack_BlockLimit(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Blocks []json.RawMessage `json:"blocks"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		requests++
		if len(p.Blocks) > 50 {
			http.Error(w, "invalid_blocks", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	events := pending(30)
	for i := range events {
		events[i].Action, events[i].Rationale, events[i].ReleaseURL = types.ActionFailed, "why", "https://example.com"
	}
	s := &SlackNotifier{HTTPClient: srv.Client(), WebhookURL: srv.URL}
	if err := s.Notify(context.Background(), events); err != nil || requests != 3 {
		t.Fatalf("err=%v requests=%d, want nil and 3", err, requests)
	}
}

// The generic webhook is read by programs: one request per event, always.
func TestShoutrrr_GenericIsNotGrouped(t *testing.T) {
	tmpl, err := newShoutrrrTemplates("", "")
	if err != nil {
		t.Fatal(err)
	}
	for service, want := range map[string]int{"generic": 20, "gotify": 1} {
		sent := 0
		c := &ShoutrrrChannel{name: "c", service: service, limits: shoutrrrLimits{Title: 200, Body: 4000}, tmpl: tmpl,
			send: func(context.Context, *ShoutrrrChannel, shoutrrrOut) error { sent++; return nil }}
		if err := c.Notify(context.Background(), pending(20)); err != nil {
			t.Fatal(err)
		}
		if sent != want {
			t.Errorf("%s: %d requests, want %d", service, sent, want)
		}
	}
}

func TestDispatcher_ReportsWhichEventsArrived(t *testing.T) {
	events := pending(4)
	events[0].Risk = types.RiskSafe // below the channel's level
	events[2].Action = types.ActionRolledBack
	n := &scriptedNotifier{fn: func(batch []Event) error {
		if batch[0].IsFailure() {
			return nil
		}
		return &DeliveryError{Failed: []int{1}, Err: errors.New("boom")}
	}}
	r := NewDispatcher([]Notifier{n}, nil, 0).Dispatch(context.Background(), events)[0]
	if !slices.Equal(r.Delivered, []int{2, 1}) || !slices.Equal(r.Undelivered, []int{3}) || r.Skipped != 1 || r.Ok() {
		t.Errorf("partial: %+v", r)
	}

	// A failed alarm call must not stop the rest, and the other way round.
	n.fn = func(batch []Event) error {
		if batch[0].IsFailure() {
			return errors.New("boom")
		}
		return nil
	}
	r = NewDispatcher([]Notifier{n}, nil, 0).Dispatch(context.Background(), events)[0]
	if !slices.Equal(r.Delivered, []int{1, 3}) || !slices.Equal(r.Undelivered, []int{2}) {
		t.Errorf("alarm failed: %+v", r)
	}
}

func TestDispatcher_OnlyChannels(t *testing.T) {
	a, b := &fakeNotifier{name: "a"}, &fakeNotifier{name: "b"}
	e := pending(1)[0]
	e.OnlyChannels = []string{"b"}
	res := NewDispatcher([]Notifier{a, b}, nil, 0).Dispatch(context.Background(), []Event{e})
	if a.calls != 0 || b.calls != 1 || len(res[0].Delivered) != 0 || len(res[1].Delivered) != 1 {
		t.Errorf("a=%d b=%d %+v", a.calls, b.calls, res)
	}
}

// Home Assistant routes by risk level, so each level gets its own list.
func TestHomeAssistant_GroupsPerLevel(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "no", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	on := config.HANotifyLevel{Persistent: true}
	h, err := NewHomeAssistant(config.HAConfig{URL: srv.URL, Token: "x", Review: on, Breaking: on}, "ha")
	if err != nil {
		t.Fatal(err)
	}
	events := pending(20)
	for i := 0; i < 10; i++ {
		events[2*i].Risk, events[2*i].Action = types.RiskBreaking, types.ActionBlocked
	}
	err = h.Notify(context.Background(), events)
	var partial *DeliveryError
	if !errors.As(err, &partial) || calls != 2 || len(partial.Failed) != 10 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	for _, i := range partial.Failed {
		if events[i].Risk != types.RiskBreaking {
			t.Errorf("event %d (%s) reported as failed, but only the breaking list failed", i, events[i].Risk)
		}
	}
}

type scriptedNotifier struct{ fn func([]Event) error }

func (s *scriptedNotifier) Name() string                              { return "s" }
func (s *scriptedNotifier) MinLevel() types.RiskLevel                 { return types.RiskReview }
func (s *scriptedNotifier) Notify(_ context.Context, e []Event) error { return s.fn(e) }
