package notifier

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	"github.com/ranklancer/bulwark/pkg/types"
)

// callFunc invokes a shoutrrrFuncs entry and returns (string result, error).
func callFunc(t *testing.T, name string, args ...any) (string, error) {
	t.Helper()
	f, ok := shoutrrrFuncs[name]
	if !ok {
		t.Fatalf("no template func %q", name)
	}
	in := make([]reflect.Value, len(args))
	for i, a := range args {
		in[i] = reflect.ValueOf(a)
	}
	out := reflect.ValueOf(f).Call(in)
	var err error
	if len(out) == 2 && !out[1].IsNil() {
		err = out[1].Interface().(error)
	}
	return out[0].String(), err
}

func TestShoutrrrTemplateRejectsRecursionAndDefines(t *testing.T) {
	for _, src := range []string{
		`{{define "a"}}{{if lt (len .) 40}}{{template "a" (printf "%s1" .)}}{{template "a" (printf "%s2" .)}}{{end}}{{end}}{{if contains "OOM" .Rationale}}{{template "a" ""}}{{end}}{{.Container}}`,
		`{{define "a"}}x{{end}}{{.Container}}`,
		`{{block "a" .}}x{{end}}`,
		`{{template "a"}}`,
		`{{if .Failure}}{{block "a" .}}x{{end}}{{end}}`,
	} {
		if _, err := newShoutrrrTemplates(src, ""); err == nil {
			t.Errorf("%q must be rejected at startup", src)
		}
	}
}

func TestShoutrrrHangingTemplateCostsOneBudgetAndKeepsAlarms(t *testing.T) {
	old := templateBudget
	templateBudget = 100 * time.Millisecond
	t.Cleanup(func() { templateBudget = old })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var started atomic.Int32
	tm := &shoutrrrTemplates{}
	var err error
	tm.body, err = template.New("b").Funcs(template.FuncMap{"hang": func() string { started.Add(1); <-release; return "x" }}).Parse(`{{ hang }}`)
	if err != nil {
		t.Fatal(err)
	}
	rs := newRecServer(t)
	ch := mustChannel(t, "ntfy://h.example.com/topic1")
	ch.override = rs.URL
	ch.tmpl = tm
	var evs []Event
	for i := 0; i < 5; i++ {
		evs = append(evs, testEvent(types.ActionRolledBack, types.RiskSafe))
	}
	start := time.Now()
	if err := ch.Notify(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > templateBudget+300*time.Millisecond {
		t.Errorf("5 events took %v; want about one budget (%v)", el, templateBudget)
	}
	rs.mu.Lock()
	n := len(rs.reqs)
	rs.mu.Unlock()
	if n != 5 {
		t.Errorf("delivered %d of 5 failure events", n)
	}
	if got := started.Load(); got != 1 {
		t.Errorf("hanging template started %d times; the breaker must stop after the first timeout", got)
	}
}

func TestShoutrrrNotifyFailuresFirstAndCtxCounted(t *testing.T) {
	rs := newRecServer(t)
	ch := mustChannel(t, "ntfy://h.example.com/topic1")
	ch.override = rs.URL
	review := testEvent(types.ActionNeedsReview, types.RiskReview)
	fail := testEvent(types.ActionRolledBack, types.RiskSafe)
	if err := ch.Notify(context.Background(), []Event{review, fail, review, fail}); err != nil {
		t.Fatal(err)
	}
	rs.mu.Lock()
	reqs := append([]recorded(nil), rs.reqs...)
	rs.mu.Unlock()
	if len(reqs) != 4 {
		t.Fatalf("got %d requests", len(reqs))
	}
	for i, r := range reqs {
		var p struct{ Priority int }
		_ = json.Unmarshal([]byte(r.Body), &p)
		if (i < 2) != (p.Priority == 5) {
			t.Errorf("request %d priority %d: failures must be sent first", i, p.Priority)
		}
	}

	rs2 := newRecServer(t)
	ch2 := mustChannel(t, "ntfy://h.example.com/topic1")
	ch2.override = rs2.URL
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ch2.Notify(ctx, []Event{review, fail, review})
	if err == nil || !strings.Contains(err.Error(), "3 events not sent") {
		t.Errorf("want a not-sent count, got %v", err)
	}
	rs2.mu.Lock()
	defer rs2.mu.Unlock()
	if len(rs2.reqs) != 0 {
		t.Errorf("sent %d events on a cancelled ctx", len(rs2.reqs))
	}
}

func TestShoutrrrTemplateFuncsBoundOutput(t *testing.T) {
	big := strings.Repeat("a", 30000)
	if _, err := callFunc(t, "replace", "", "xx", "hello"); err == nil {
		t.Error("replace with empty old must be rejected")
	}
	if _, err := callFunc(t, "replace", "a", "bbbb", big); err == nil {
		t.Error("replace growing past the output cap must fail")
	}
	if out, err := callFunc(t, "replace", "a", "b", big); err != nil || len(out) != len(big) {
		t.Errorf("shrinking/neutral replace must work: %v", err)
	}
	if _, err := callFunc(t, "printf", "%100000000s", "x"); err == nil {
		t.Error("printf with a huge width must fail")
	}
	if out, err := callFunc(t, "truncate", 1<<30, big); err != nil || len(out) > maxTemplateOut {
		t.Errorf("truncate: %v", err)
	}
}

func TestShoutrrrQuerySemicolonAndDuplicates(t *testing.T) {
	_, err := parseShoutrrr(0, "ntfy://h.example.com/topic1?token=tk_abc;def", types.RiskReview, nil)
	if err == nil || !strings.Contains(err.Error(), "malformed query string") || strings.Contains(err.Error(), "tk_abc") || strings.Contains(err.Error(), "def") {
		t.Errorf("semicolon in a value must be a clean startup error: %v", err)
	}
	for _, c := range []struct{ q, want, notWant string }{
		{"?Priority=1&priority=9", "priority", ""},
		{"?priority=1&priority=9", "priority", ""},
		{"?zzsecret=1&ZZsecret=2", "duplicate", "zzsecret"},
	} {
		_, err := parseShoutrrr(0, "ntfy://h.example.com/topic1"+c.q, types.RiskReview, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) || (c.notWant != "" && strings.Contains(strings.ToLower(err.Error()), c.notWant)) {
			t.Errorf("%s: %v", c.q, err)
		}
	}
}

func TestShoutrrrGenericExtrasScrubbed(t *testing.T) {
	extra := "extra" + "Val" + "ue99"
	rs := newRecServer(t)
	rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("echo " + extra))
	}
	ch := mustChannel(t, "generic://hooks.example.com/in?template=json&$apikey="+extra)
	ch.override = rs.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
	if err == nil || strings.Contains(err.Error(), extra) {
		t.Errorf("extra value must be scrubbed: %v", err)
	}
}

func TestShoutrrrSlackBotErrorOnLongBody(t *testing.T) {
	for name, body := range map[string]string{
		"ok false long": `{"ok":false,"error":"channel_not_found","pad":"` + strings.Repeat("x", 400) + `"}`,
		"non json":      "<html>gateway</html>",
	} {
		rs := newRecServer(t)
		rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) { _, _ = w.Write([]byte(body)) }
		ch := mustChannel(t, "slack://xox"+tokSlackBot+"@C0123")
		ch.override = rs.URL
		err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
		if err == nil {
			t.Errorf("%s: must be an error", name)
		}
	}
	rs := newRecServer(t)
	rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) {
		_, _ = w.Write([]byte(`{"ok":false,"error":"channel_not_found","pad":"` + strings.Repeat("x", 400) + `"}`))
	}
	ch := mustChannel(t, "slack://xox"+tokSlackBot+"@C0123")
	ch.override = rs.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
	if err == nil || !strings.Contains(err.Error(), "channel_not_found") {
		t.Errorf("error should carry the slack error code: %v", err)
	}
}

func TestShoutrrrScrubLongestFirstAndShortTopic(t *testing.T) {
	c := &ShoutrrrChannel{secrets: []string{"abc123", "abc123def456"}}
	if got := c.scrub("x abc123def456 y"); got != "x *** y" {
		t.Errorf("longest secret must win: %q", got)
	}
	rs := newRecServer(t)
	rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("no such topic zq7"))
	}
	ch := mustChannel(t, "ntfy://h.example.com/zq7")
	ch.override = rs.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
	if err == nil || strings.Contains(err.Error(), "zq7") {
		t.Errorf("short topic must be scrubbed: %v", err)
	}
}

func TestShoutrrrDocumentedKeysNamedInError(t *testing.T) {
	for url, key := range map[string]string{
		"smtp://u:p" + "@mail.example.com:587/?from=a@example.com&to=b@example.com&usestarttls=yes":     "usestarttls",
		"smtp://u:p" + "@mail.example.com:587/?from=a@example.com&to=b@example.com&requirestarttls=yes": "requirestarttls",
		"gotify://g.example.com/" + tokGotify + "?level=2":                                              "level",
	} {
		_, err := parseShoutrrr(0, url, types.RiskReview, nil)
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: want error naming it, got %v", key, err)
		}
	}
}
