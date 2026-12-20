package notifier

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Discord forum/media-channel webhooks reject a post without thread_id
// (HTTP 400, code 220001). A failure alarm must still be delivered there.
func TestShoutrrrDiscordForumWebhookKeepsFailureAlarm(t *testing.T) {
	rs := newRecServer(t)
	rs.reply = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Query().Get("thread_id") == "" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"code":220001}`))
			return
		}
		w.WriteHeader(204)
	}
	ch := mustChannel(t, "discord://"+tokDiscord+"@"+idDiscord+"?thread_id=456")
	ch.override = rs.URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionRolledBack, types.RiskSafe)}); err != nil {
		t.Fatalf("failure alarm dropped on a forum webhook: %v", err)
	}
}

// The formatting built-ins can allocate without bound before any cap applies
// (whole-struct printing, %[1]v indexes, runtime-built formats), so they are
// rejected at parse time, even inside a branch the startup dry run never takes.
func TestShoutrrrFormattingBuiltinsRejectedAtParse(t *testing.T) {
	dots := strings.TrimSpace(strings.Repeat(". ", 2040))
	for _, tpl := range []string{
		`{{if .Synthetic}}ok{{else}}{{$s := printf "%1000s" ""}}{{$f := replace " " "%[1]v" $s}}{{printf $f .}}{{end}}`,
		`{{if .Synthetic}}ok{{else}}{{print ` + dots + `}}{{end}}`,
		`{{printf "%[1]s%[1]s%[1]s" .Changelog}}`,
		`{{with .Container}}{{. | html}}{{end}}`,
		`{{if eq (js .Container) "x"}}y{{end}}`,
		`{{urlquery .Image}}`,
		`{{println .Image}}`,
		`{{call .Container}}`,
	} {
		for _, asTitle := range []bool{true, false} {
			title, body := tpl, ""
			if !asTitle {
				title, body = "", tpl
			}
			if _, err := newShoutrrrTemplates(title, body); err == nil || !strings.Contains(err.Error(), "not supported in notification templates") {
				t.Errorf("title=%v %q: %v", asTitle, tpl, err)
			}
		}
	}
	if _, err := newShoutrrrTemplates("{{ .Container }} {{ upper .Risk }}", "{{ .Rationale }}"); err != nil {
		t.Errorf("plain template rejected: %v", err)
	}
}

// Scrub replacements shorten the buffer, which can pull the start of a
// secret straddling the read end inside the limit; it must still be masked.
func TestShoutrrrReadScrubbedMasksStraddlingPrefix(t *testing.T) {
	ch := mustChannel(t, "ntfy://h.example.com/topic1?token="+tokNtfy)
	limit := 1024
	body := tokNtfy + strings.Repeat("a", limit-len(tokNtfy)+1) + tokNtfy
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(body))}
	got := ch.readScrubbed(resp, limit)
	if strings.Contains(got, tokNtfy[:4]) {
		t.Errorf("secret prefix survived: ...%s", got[max(0, len(got)-40):])
	}
	if !strings.HasSuffix(got, "***") {
		t.Errorf("expected a masked tail: ...%s", got[max(0, len(got)-40):])
	}
}

func TestShoutrrrGotifyEscapedPrefixStaysEscaped(t *testing.T) {
	ch := mustChannel(t, "gotify://h.example.com/a%3Fx/"+tokGotify)
	var prod string
	ch.reqHook = func(r *http.Request) { prod = r.URL.String() }
	ch.override = newRecServer(t).URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)}); err != nil {
		t.Fatal(err)
	}
	if prod != "https://h.example.com/a%3Fx/message" {
		t.Errorf("target = %q", prod)
	}
}

// A Discord alarm refused with a 4xx because of a URL option (locked thread,
// refused username) is retried once as a plain root post.
func TestShoutrrrDiscordAlarmRetriesPlainOn4xx(t *testing.T) {
	var uris, bodies []string
	rs := newRecServer(t)
	rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) {
		uris, bodies = append(uris, r.URL.RequestURI()), append(bodies, string(b))
		if r.URL.Query().Get("thread_id") != "" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(204)
	}
	ch := mustChannel(t, "discord://"+tokDiscord+"@"+idDiscord+"?thread_id=456&username=ops")
	ch.override = rs.URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err != nil {
		t.Fatalf("alarm dropped: %v", err)
	}
	if len(uris) != 2 || strings.Contains(uris[1], "thread_id") || strings.Contains(bodies[1], "username") {
		t.Errorf("want a plain retry, got %v %v", uris, bodies)
	}
	// Routine events are not retried.
	uris = nil
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)}); err == nil || len(uris) != 1 {
		t.Errorf("routine event: err=%v posts=%d", err, len(uris))
	}
}

func TestShoutrrrDiscordRefusedUsername(t *testing.T) {
	for _, u := range []string{"Discord%20Alerts", "myclyde", strings.Repeat("a", 81)} {
		_, err := parseShoutrrr(0, "discord://"+tokDiscord+"@"+idDiscord+"?username="+u, types.RiskReview, nil)
		if err == nil || !strings.Contains(err.Error(), "refused by Discord") {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestShoutrrrControlCharCredentialIsStartupError(t *testing.T) {
	for _, raw := range []string{
		"gotify://h.example.com/Tok%0Aen",
		"ntfy://h.example.com/topic1?token=ab%0Acd",
		"telegram://123:sec%0Aret@telegram?chats=1",
		"ntfy://us" + "er:pa%7Fss" + "@h.example.com/topic1",
	} {
		_, err := parseShoutrrr(0, raw, types.RiskReview, nil)
		if err == nil || !strings.Contains(err.Error(), "control character") {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// A banned call inside a chain node, (printf ...).X, behind a branch the
// startup dry run never takes, must still be a parse-time error.
func TestShoutrrrFormattingBuiltinInChainRejected(t *testing.T) {
	for _, tpl := range []string{
		`{{ if false }}{{ (printf "x").X }}{{ end }}ok`,
		`{{ if gt (len .Changelog) 100 }}{{ (printf "%01000000[1]d" 1).X }}{{ end }}ok`,
		`{{ if (print .).X }}y{{ end }}`,
		`{{ $v := (urlquery .Image).X }}`,
	} {
		if _, err := newShoutrrrTemplates("", tpl); err == nil || !strings.Contains(err.Error(), "not supported") {
			t.Errorf("%q: %v", tpl, err)
		}
	}
}

func TestShoutrrrDiscordRetryKeepsFirstErrorAndSkips429(t *testing.T) {
	var posts int
	rs := newRecServer(t)
	code := 403
	rs.reply = func(w http.ResponseWriter, r *http.Request, b []byte) {
		posts++
		w.WriteHeader(code)
		if r.URL.Query().Get("thread_id") != "" {
			_, _ = w.Write([]byte("thread locked"))
		}
	}
	ch := mustChannel(t, "discord://"+tokDiscord+"@"+idDiscord+"?thread_id=456")
	ch.override = rs.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)})
	if err == nil || !strings.Contains(err.Error(), "thread locked") || posts != 2 {
		t.Errorf("want both errors after one retry: posts=%d err=%v", posts, err)
	}
	posts, code = 0, 429
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err == nil || posts != 1 {
		t.Errorf("429 must not be retried: posts=%d err=%v", posts, err)
	}
}

func TestShoutrrrTemplateCallCountCapped(t *testing.T) {
	ok := "{{ .Container | upper }}" + strings.Repeat("{{ lower .Image }}", maxTemplateCalls-1)
	if _, err := newShoutrrrTemplates("", ok); err != nil {
		t.Errorf("%d calls rejected: %v", maxTemplateCalls, err)
	}
	if _, err := newShoutrrrTemplates("", ok+"{{ upper .Image }}"); err == nil || !strings.Contains(err.Error(), "too many function calls") {
		t.Errorf("over the cap: %v", err)
	}
}
