package notifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"text/template"
	"time"
	"unicode/utf16"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Review-round regression tests (U12): each fails on the pre-fix code.

func TestShoutrrrParseErrorsNeverLeakPasswordFragments(t *testing.T) {
	// A password with "/", "?" or "#" splits the authority; net/url then
	// reports the text after ":" as an invalid port.
	seps := []string{"/", "?", "#"}
	forms := map[string]string{
		"smtp":     "smtp://user:%s" + "@mail.example.com:587/?from=a@example.com&to=b@example.com",
		"ntfy":     "ntfy://user:%s" + "@ntfy.example.com/topic1",
		"generic":  "generic://user:%s" + "@hooks.example.com/hook",
		"telegram": "telegram://123456:%s@telegram?chats=1",
	}
	for name, form := range forms {
		for _, sep := range seps {
			head, tail := "Sup3rHead"+name, "T4ilPart"+name
			raw := strings.Replace(form, "%s", head+sep+tail, 1)
			_, err := parseShoutrrr(0, raw, types.RiskReview, nil)
			if err == nil {
				// Some forms legitimately parse (secret moves to the query); only
				// the failing ones are under test.
				continue
			}
			for _, frag := range []string{head, tail, "Sup3r", "T4il"} {
				if strings.Contains(err.Error(), frag) {
					t.Errorf("%s sep %q: error leaks %q: %v", name, sep, frag, err)
				}
			}
			want := "malformed URL"
			if sep == "#" {
				want = "'#' must be percent-encoded as %23"
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s sep %q: unexpected error %v", name, sep, err)
			}
		}
	}
	// "/" must actually exercise the malformed path for every service.
	for name, form := range forms {
		raw := strings.Replace(form, "%s", "Sup3rHead/T4il", 1)
		if _, err := parseShoutrrr(0, raw, types.RiskReview, nil); err == nil {
			t.Errorf("%s: expected a parse failure for a '/' in the password", name)
		}
	}
}

func TestShoutrrrUnknownParamNeverEchoesSecretText(t *testing.T) {
	for _, raw := range []string{
		"ntfy://h.example.com/topic1?token=abc&Sup3rS3cretTail",
		"ntfy://h.example.com/topic1?mysecretword",
		"generic://h.example.com/p?Sup3r%26S3cret",
		"gotify://h.example.com/tok?Sup3rS3cret=1",
	} {
		_, err := parseShoutrrr(0, raw, types.RiskReview, nil)
		if err == nil {
			t.Fatalf("%q should fail", raw)
		}
		for _, frag := range []string{"Sup3r", "S3cret", "secretword"} {
			if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(frag)) {
				t.Errorf("%q: error leaks %q: %v", raw, frag, err)
			}
		}
	}
	// A near-miss is not echoed either (it may be secret text); the error
	// lists the supported parameters instead.
	_, err := parseShoutrrr(0, "ntfy://h.example.com/topic1?priorty=1", types.RiskReview, nil)
	if err == nil || strings.Contains(err.Error(), "priorty") || !strings.Contains(err.Error(), "supported: click, disabletls") {
		t.Errorf("near-miss handling: %v", err)
	}
}

func TestShoutrrrFailureReasonSurvivesTruncation(t *testing.T) {
	ch := mustChannel(t, "pushover://shoutrrr:"+tokPushApp+"@"+keyPushUser+"/")
	tm, err := newShoutrrrTemplates("", "{{ .Changelog }}\n{{ .Rationale }}")
	if err != nil {
		t.Fatal(err)
	}
	e := testEvent(types.ActionRolledBack, types.RiskSafe)
	e.Changelog = strings.Repeat("c", 3000)
	e.Rationale = "health check failed: exit 1"
	_, body, _ := tm.render(e, ch.limits)
	if !strings.HasSuffix(body, e.Rationale) || len([]rune(body)) > 1024 {
		t.Errorf("rationale lost or over cap (%d runes): ...%q", len([]rune(body)), body[max(0, len(body)-60):])
	}
}

func TestShoutrrrFailureTitleKeepsUrgencyMarker(t *testing.T) {
	tm, err := newShoutrrrTemplates("{{ .Container }} news", "")
	if err != nil {
		t.Fatal(err)
	}
	ch := mustChannel(t, "slack://hook:T1-B2-"+hookSecret+"@webhook")
	ch.tmpl = tm
	rs := newRecServer(t)
	ch.override = rs.URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionRolledBack, types.RiskSafe)}); err != nil {
		t.Fatal(err)
	}
	if text, _ := jsonField(t, rs.last(t).Body, "text").(string); !strings.Contains(text, "*ROLLBACK: web news*") {
		t.Errorf("failure marker missing from title: %q", text)
	}
	// Non-failures are untouched; the prefixes ([test]) are kept.
	for _, c := range []struct {
		e    Event
		want string
	}{
		{testEvent(types.ActionAutoUpdated, types.RiskSafe), "web news"},
		{func() Event { e := testEvent(types.ActionFailed, types.RiskReview); e.Synthetic = true; return e }(), "[test] Update FAILED: web news"},
		{testEvent(types.ActionBlocked, types.RiskSafe), "Update held, not applied: web news"},
	} {
		title, _, _ := tm.render(c.e, shoutrrrLimits{Title: 100, Body: 100})
		if title != c.want {
			t.Errorf("title = %q want %q", title, c.want)
		}
	}
}

func TestShoutrrrSMTPFailureHeaders(t *testing.T) {
	ch := mustChannel(t, "smtp://mail.example.com/?from=a@example.com&to=b@example.com")
	var msg string
	ch.mailSend = func(_ string, _ []string, m []byte) error { msg = string(m); return nil }
	_ = ch.Notify(context.Background(), []Event{testEvent(types.ActionRolledBack, types.RiskSafe)})
	if !strings.Contains(msg, "Importance: high\r\n") || !strings.Contains(msg, "X-Priority: 1\r\n") {
		t.Errorf("failure mail lacks priority headers:\n%s", msg)
	}
	_ = ch.Notify(context.Background(), []Event{testEvent(types.ActionAutoUpdated, types.RiskSafe)})
	if strings.Contains(msg, "X-Priority") {
		t.Errorf("calm mail must not be high priority:\n%s", msg)
	}
}

func TestShoutrrrSnippetScrubbedBeforeCut(t *testing.T) {
	rs := newRecServer(t)
	// The token starts 250 bytes in, so the 256-byte cut lands inside it.
	rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(strings.Repeat("x", 250) + tokNtfy + " tail"))
	}
	ch := mustChannel(t, "ntfy://h.example.com/topic1?token="+tokNtfy)
	ch.override = rs.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), tokNtfy[:6]) {
		t.Errorf("partial secret survived the cut: %v", err)
	}
}

func TestShoutrrrCRAMMD5NeedsTLS(t *testing.T) {
	a := &tlsOnlyAuth{smtp.CRAMMD5Auth("u", "p")}
	if _, _, err := a.Start(smtpInfo(false, "mail.example.com")); err == nil {
		t.Error("CRAM-MD5 must be refused on a clear channel")
	}
	if _, _, err := a.Start(smtpInfo(true, "mail.example.com")); err != nil {
		t.Error(err)
	}
	if _, _, err := a.Start(smtpInfo(false, "localhost")); err != nil {
		t.Error(err)
	}
}

func TestShoutrrrTemplateRangeRejectedAndBudgeted(t *testing.T) {
	start := time.Now()
	for _, src := range []string{
		`{{ range 2000000000 }}x{{ end }}`,
		`{{ if .Failure }}{{ range $i := 2000000000 }}{{ end }}{{ end }}`,
		`{{ define "x" }}{{ range 5 }}{{ end }}{{ end }}{{ template "x" }}`,
	} {
		if _, err := newShoutrrrTemplates(src, ""); err == nil || !strings.Contains(err.Error(), "range") {
			t.Errorf("%q must be rejected at validation: %v", src, err)
		}
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Errorf("validation was not fast: %v", time.Since(start))
	}

	// Runtime budget: a template that blocks falls back to the default text.
	old := templateBudget
	templateBudget = 30 * time.Millisecond
	t.Cleanup(func() { templateBudget = old })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	tm := &shoutrrrTemplates{}
	var err error
	tm.body, err = template.New("b").Funcs(template.FuncMap{"hang": func() string { <-release; return "x" }}).Parse(`{{ hang }}`)
	if err != nil {
		t.Fatal(err)
	}
	e := testEvent(types.ActionNeedsReview, types.RiskReview)
	_, body, note := tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
	if note == nil || !strings.Contains(note.Error(), "time budget") || body != ntfyBodyFor(e) {
		t.Errorf("timeout fallback: body=%q note=%v", body, note)
	}
}

func TestShoutrrrDoesNotFollowRedirects(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Header.Get("X-Token"))
		mu.Unlock()
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	ch := mustChannel(t, "generic://hooks.example.com/hook?@X-Token=custom-secret-hdr")
	ch.override = redir.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("a 307 must surface as an error, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 0 {
		t.Errorf("redirect target was contacted with headers %v", hits)
	}
}

func TestShoutrrrGotifyFailureAlwaysTen(t *testing.T) {
	rs := newRecServer(t)
	ch := mustChannel(t, "gotify://h.example.com/"+tokGotify+"?priority=9")
	ch.override = rs.URL
	_ = ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)})
	if jsonField(t, rs.last(t).Body, "priority") != 10.0 {
		t.Errorf("gotify failure priority = %v", jsonField(t, rs.last(t).Body, "priority"))
	}
}

func TestShoutrrrNtfyEmptyHostDefaultsToNtfySh(t *testing.T) {
	ch := mustChannel(t, "ntfy:///topic1")
	var prod string
	ch.reqHook = func(r *http.Request) { prod = r.URL.Host }
	ch.override = newRecServer(t).URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)}); err != nil {
		t.Fatal(err)
	}
	if prod != "ntfy.sh" {
		t.Errorf("host = %q", prod)
	}
}

func TestShoutrrrTelegramCountsUTF16(t *testing.T) {
	ch := mustChannel(t, "telegram://"+tokTG+"@telegram?chats=1")
	tm, err := newShoutrrrTemplates("", strings.Repeat("😀", 2000))
	if err != nil {
		t.Fatal(err)
	}
	ch.tmpl = tm
	rs := newRecServer(t)
	ch.override = rs.URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionAutoUpdated, types.RiskSafe)}); err != nil {
		t.Fatal(err)
	}
	text, _ := jsonField(t, rs.last(t).Body, "text").(string)
	if n := len(utf16.Encode([]rune(text))); n > 4096 {
		t.Errorf("telegram text is %d UTF-16 units (> 4096)", n)
	}
}
