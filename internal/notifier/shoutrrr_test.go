package notifier

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/shoutrrr golden files")

// Key-shaped literals are assembled from pieces so secret scanners do not
// mistake test fixtures for real credentials.
var (
	tokDiscord  = "dc" + "tok-" + "Fx81" + "qz"
	idDiscord   = "7001" + "2345"
	tokSlackBot = "b:" + "3344" + "-fakebot" + "tok"
	tokTG       = "424242" + ":" + "fake" + "-bot-" + "secret"
	tokPushApp  = "pushapp" + "tok81"
	keyPushUser = "pushuser" + "key22"
	tokGotify   = "gotify" + "app" + "tok7"
	tokNtfy     = "ntfy" + "bearer" + "tok9"
	hookSecret  = "SLK" + "hook" + "secret77"
)

// ---- recording server -------------------------------------------------------

type recorded struct {
	Method, URI, Header, Body string
}

// fixtureLabels names every credential fixture, so goldens show WHICH value
// was sent where (e.g. "Bearer <ntfy_token>"): sending the wrong credential
// changes the golden. Longest values are replaced first.
var fixtureLabels = []struct{ val, label string }{
	{tokNtfy, "ntfy_token"},
	{"p4ss", "ntfy_pass"},
	{"alerts-topic", "ntfy_topic"},
	{tokDiscord, "discord_token"},
	{idDiscord, "discord_id"},
	{"xo" + "xb-3344-fake" + "bottok", "slack_bot_token"},
	{hookSecret, "slack_hook_secret"},
	{tokGotify, "gotify_token"},
	{tokPushApp, "pushover_app_token"},
	{keyPushUser, "pushover_user_key"},
	{tokTG, "telegram_token"},
	{"abc12345", "generic_header_secret"},
	{"extrasrc77", "generic_extra_source"},
}

func labelFixtures(s string) string {
	ls := append([]struct{ val, label string }(nil), fixtureLabels...)
	sort.SliceStable(ls, func(i, j int) bool { return len(ls[i].val) > len(ls[j].val) })
	for _, l := range ls {
		s = strings.ReplaceAll(s, l.val, "<"+l.label+">")
	}
	return s
}

// redactAuth keeps the scheme of an Authorization value and names the
// credential; Basic values are decoded so the user:pass pair is checked.
func redactAuth(v string) string {
	scheme, cred, ok := strings.Cut(v, " ")
	if !ok {
		return labelFixtures(v)
	}
	if scheme == "Basic" {
		if dec, err := base64.StdEncoding.DecodeString(cred); err == nil {
			return "Basic <base64 " + labelFixtures(string(dec)) + ">"
		}
	}
	return scheme + " " + labelFixtures(cred)
}

type recServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []recorded
	// reply customises the response; nil = 200 {"ok":true}.
	reply func(w http.ResponseWriter, r *http.Request, body []byte)
}

func newRecServer(t *testing.T) *recServer {
	t.Helper()
	rs := &recServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var hs []string
		for k, v := range r.Header {
			switch k {
			case "Authorization":
				hs = append(hs, "Authorization: "+redactAuth(strings.Join(v, ",")))
			case "X-Gotify-Key":
				hs = append(hs, "X-Gotify-Key: "+labelFixtures(strings.Join(v, ",")))
			case "User-Agent", "Accept-Encoding", "Content-Length":
			default:
				hs = append(hs, k+": "+strings.Join(v, ","))
			}
		}
		sort.Strings(hs)
		rs.mu.Lock()
		rs.reqs = append(rs.reqs, recorded{r.Method, r.URL.RequestURI(), strings.Join(hs, "\n"), string(b)})
		rs.mu.Unlock()
		if rs.reply != nil {
			rs.reply(w, r, b)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *recServer) last(t *testing.T) recorded {
	t.Helper()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if len(rs.reqs) == 0 {
		t.Fatal("no request recorded")
	}
	return rs.reqs[len(rs.reqs)-1]
}

func mustChannel(t *testing.T, raw string) *ShoutrrrChannel {
	t.Helper()
	ch, err := parseShoutrrr(0, raw, types.RiskReview, nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return ch
}

func testEvent(a types.UpdateAction, r types.RiskLevel) Event {
	return Event{
		Container: "web", Image: "registry.example.com/app/web:1.2", ComposeProject: "shop",
		Risk: r, Action: a, From: "1.2.3", To: "1.2.4", Kind: types.ChangePatch,
		Rationale: "because", ReleaseURL: "https://example.com/notes",
		Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

// ---- golden -----------------------------------------------------------------

func normalise(ch *ShoutrrrChannel, s string) string {
	s = labelFixtures(s)
	for _, sec := range ch.secrets {
		// Generic secrets include the whole path; redact only the secret
		// segment so the golden still shows the path shape.
		if ch.service == "generic" && strings.Contains(sec, "/") {
			continue
		}
		// Anything long that is not a named fixture must not leak either.
		if len(sec) >= 6 && !strings.Contains(sec, "<") {
			s = strings.ReplaceAll(s, sec, "<unlabelled_secret>")
		}
	}
	return s
}

func prettyBody(b string) string {
	var v any
	if json.Unmarshal([]byte(b), &v) == nil {
		out, _ := json.MarshalIndent(v, "", "  ")
		return string(out)
	}
	return b
}

func goldenCheck(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", "shoutrrr", name+".golden")
	if *updateGolden {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != got {
		t.Errorf("golden mismatch for %s\n--- want\n%s\n--- got\n%s", name, want, got)
	}
}

var goldenCases = []struct{ name, url string }{
	{"ntfy", "ntfy://ntfy.example.com/alerts-topic?tags=whale,box&click=https://example.com/c"},
	{"ntfy_auth_http", "ntfy://u:p4ss@example.com:8080/alerts-topic?scheme=http&priority=low&token=" + tokNtfy},
	{"ntfy_basic", "ntfy://u:p4ss@example.com/alerts-topic"},
	{"discord", "discord://" + tokDiscord + "@" + idDiscord + "?thread_id=555&username=bulwark"},
	{"slack_hook", "slack://hook:T0A1-B0C2-" + hookSecret + "@webhook?botname=bulwark&icon=:whale:"},
	{"slack_bot", "slack://xox" + tokSlackBot + "@C0123?thread_ts=1700000000.0001"},
	{"gotify", "gotify://gotify.example.com/sub/" + tokGotify + "?priority=4"},
	{"pushover", "pushover://shoutrrr:" + tokPushApp + "@" + keyPushUser + "/?devices=phone,tablet"},
	{"telegram", "telegram://" + tokTG + "@telegram?chats=@example_chan,-100200&parsemode=HTML&preview=no"},
	{"generic_text", "generic+https://hooks.example.com/in/" + hookSecret + "?@X-Token=abc12345&method=PUT"},
	{"generic_json", "generic://hooks.example.com/in?template=json&titlekey=subject&messagekey=text&$source=extrasrc77&disabletls=yes"},
}

func TestShoutrrrGolden(t *testing.T) {
	events := map[string]Event{
		"review": testEvent(types.ActionNeedsReview, types.RiskReview),
		"failed": testEvent(types.ActionRolledBack, types.RiskSafe),
	}
	for _, c := range goldenCases {
		for evName, ev := range events {
			t.Run(c.name+"_"+evName, func(t *testing.T) {
				rs := newRecServer(t)
				ch := mustChannel(t, c.url)
				ch.override = rs.URL
				// Production target, captured before the httptest override.
				prod := ""
				ch.reqHook = func(r *http.Request) { prod = r.URL.Scheme + "://" + r.URL.Host + r.URL.EscapedPath() }
				if err := ch.Notify(context.Background(), []Event{ev}); err != nil {
					t.Fatalf("notify: %v", err)
				}
				r := rs.last(t)
				got := fmt.Sprintf("%s %s\nTARGET %s\n%s\n\n%s\n", r.Method, r.URI, prod, r.Header, prettyBody(r.Body))
				goldenCheck(t, c.name+"_"+evName, normalise(ch, got))
			})
		}
	}
}

func TestShoutrrrSMTPGolden(t *testing.T) {
	ch := mustChannel(t, "smtp://user:smtppw99@example.com:587/?from=bulwark@example.com&fromname=Bulwark&to=ops@example.com,dev@example.com&encryption=ExplicitTLS")
	var gotFrom string
	var gotTo []string
	var gotMsg []byte
	ch.mailSend = func(from string, to []string, msg []byte) error { gotFrom, gotTo, gotMsg = from, to, msg; return nil }
	ch.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("MAIL FROM:%s RCPT:%s\n%s", gotFrom, strings.Join(gotTo, ","), strings.ReplaceAll(string(gotMsg), "\r\n", "\n"))
	goldenCheck(t, "smtp_failed", got)
}

// ---- parsing ----------------------------------------------------------------

func TestShoutrrrParse(t *testing.T) {
	good := []string{
		"ntfy://ntfy.example.com/topic1",
		"ntfy://ntfy.example.com/topic1?priority=max&scheme=https&disabletls=no&markdown=yes",
		"discord://tok@123",
		"discord://tok@123?color=0xff0000&avatar=https://example.com/a.png",
		"slack://hook:T1-B2-secret@webhook",
		"slack://xoxb:1-2-abc@general",
		"smtp://mail.example.com/?from=a@example.com&to=b@example.com",
		"smtp://u:p@example.com:465/?from=a@example.com&to=b@example.com&auth=Login",
		"smtp://u:p@localhost:25/?from=a@example.com&to=b@example.com&auth=CRAMMD5&encryption=None",
		"smtp://u:p@example.com:25/?from=a@example.com&to=b@example.com&auth=CRAMMD5",
		"ntfy:///topic1",
		"gotify://gotify.example.com/tok",
		"gotify://gotify.example.com:8080/sub/tok?disabletls=yes&priority=10",
		"pushover://shoutrrr:apptok@userkey/",
		"telegram://1:2@telegram?chats=123&notification=no&parsemode=MarkdownV2",
		"generic://hooks.example.com/x",
		"generic+http://hooks.example.com/x?method=PATCH&contenttype=text/csv",
	}
	for _, u := range good {
		if _, err := parseShoutrrr(3, u, types.RiskReview, nil); err != nil {
			t.Errorf("%s should parse: %v", u, err)
		}
	}
	bad := []struct{ url, want string }{
		{"", "not a shoutrrr URL"},
		{"no-scheme", "not a shoutrrr URL"},
		{"Bad_Scheme!://x", "invalid scheme"},
		{"matrix://user:pw@host/room", `unsupported shoutrrr scheme "matrix"`},
		{"ntfy://ntfy.example.com/t1?bogus=1", "an unknown parameter"},
		{"ntfy://ntfy.example.com/t1?title=x", `parameter "title"`},
		{"ntfy://ntfy.example.com/a/b", "topic"},
		{"smtp://u:p@example.com:25/?from=a@example.com&to=b@example.com&auth=CRAMMD5&encryption=None", "TLS"},
		{"discord://tok@abc", "discord://TOKEN@WEBHOOK_ID"},
		{"ntfy://h/topic1?priority=9", "priority"},
		{"ntfy://h/topic1?scheme=ftp", "scheme"},
		{"ntfy://h/topic1?disabletls=maybe", "disabletls"},
		{"discord://tok@123?nope=1", "an unknown parameter"},
		{"discord://tok@123?thread_id=abc", "thread_id"},
		{"discord://tok@123?color=zz", "color"},
		{"discord://@", "discord://TOKEN@WEBHOOK_ID"},
		{"slack://hook:bad@webhook", "hook token"},
		{"slack://hook:T1-B2-s@elsewhere", "webhook"},
		{"slack://hook:T1-B2-s@webhook?thread_ts=1", "thread_ts"},
		{"slack://xoxb:1-2@c?zzz=1", "an unknown parameter"},
		{"slack://plain@c", "expected slack"},
		{"slack://T1/B2/tok", "expected slack"},
		{"smtp://h/?to=b@example.com", "from"},
		{"smtp://h/?from=a@example.com", "to"},
		{"smtp://h/?from=a@example.com&to=nope", "to"},
		{"smtp://h/?from=a@example.com&to=b@example.com&auth=OAuth2", "auth"},
		{"smtp://h/?from=a@example.com&to=b@example.com&auth=plain", "username"},
		{"smtp://h/?from=a@example.com&to=b@example.com&encryption=x", "encryption"},
		{"smtp://h/?from=a@example.com&to=b@example.com&usehtml=yes", `parameter "usehtml"`},
		{"smtp://h:99999/?from=a@example.com&to=b@example.com", "port"},
		{"gotify://h/", "token"},
		{"gotify://h/t?useheader=no", `parameter "useheader"`},
		{"gotify://h/t?priority=11", "priority"},
		{"pushover://shoutrrr:t@u/?priority=2", "priority"},
		{"pushover://shoutrrr:t@u/?retry=60", `parameter "retry"`},
		{"pushover://u/", "pushover://"},
		{"telegram://1:2@telegram", "chats"},
		{"telegram://1:2@telegram?chats=bad%20id", "chats"},
		{"telegram://1:2@telegram?chats=1&parsemode=rtf", "parsemode"},
		{"telegram://1:2@telegram?chats=1&apiurl=http://x", `parameter "apiurl"`},
		{"telegram://onlytoken@telegram?chats=1", "bot token"},
		{"generic://h/p?template=xml", "template"},
		{"generic://h/p?method=GET", "method"},
		{"generic://h/p?skiptlsverify=yes", `parameter "skiptlsverify"`},
		{"generic://h/p?$a=b", "template=json"},
		{"generic+https://h/p?disabletls=yes", "generic+"},
		{"generic://h/p?@Bad Name=x", "@header"},
		{"generic://h/p?other=1", "an unknown parameter"},
		{"generic://", "host"},
	}
	for _, c := range bad {
		_, err := parseShoutrrr(0, c.url, types.RiskReview, nil)
		if err == nil {
			t.Errorf("%q should fail", c.url)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %q lacks %q", c.url, err, c.want)
		}
		for _, leak := range []string{"pw@", "secret", "apptok", "tok@", "hooks.example", "@example.com"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%q: error %q leaks %q", c.url, err, leak)
			}
		}
	}
	// Unknown scheme: only the scheme is named.
	_, err := parseShoutrrr(0, "matrix://user:hunter2@example.com/room?token=abc", types.RiskReview, nil)
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "host.example.com") || strings.Contains(err.Error(), "abc") {
		t.Errorf("unknown scheme error leaks: %v", err)
	}
	// Malformed URL: net/url echoes input; we must not.
	_, err = parseShoutrrr(0, "ntfy://user:pw%zz@h/t", types.RiskReview, nil)
	if err == nil || strings.Contains(err.Error(), "pw%zz") {
		t.Errorf("malformed URL error: %v", err)
	}
	ch, _ := parseShoutrrr(7, "gotify://gotify.example.com/"+tokGotify, types.RiskReview, nil)
	if ch.Name() != "shoutrrr[7]:gotify" || strings.Contains(ch.Name(), "example") || ch.Service() != "gotify" {
		t.Errorf("name = %q", ch.Name())
	}
}

// ---- secrets never leak -----------------------------------------------------

func TestShoutrrrNoSecretLeaks(t *testing.T) {
	const leak = "LEAKTOKEN" + "Zq81xv"
	urls := map[string]string{
		"ntfy":       "ntfy://u:" + leak + "pw@example.com/" + "topic" + leak + "?token=" + leak,
		"discord":    "discord://" + leak + "@123456789",
		"slack_hook": "slack://hook:T1-B2-" + leak + "@webhook",
		"slack_bot":  "slack://xoxb:" + leak + "@C1",
		"gotify":     "gotify://gotify.example.com/" + leak,
		"pushover":   "pushover://shoutrrr:" + leak + "@" + leak + "usr/",
		"telegram":   "telegram://99:" + leak + "@telegram?chats=1,2&parsemode=HTML",
		"generic":    "generic://hooks.example.com/" + leak + "path?@Authorization=Bearer%20" + leak,
		"smtp":       "smtp://user:" + leak + "@example.com/?from=a@example.com&to=b@example.com",
	}
	for name, raw := range urls {
		t.Run(name, func(t *testing.T) {
			// (a) connection failure.
			dead := httptest.NewServer(http.NotFoundHandler())
			deadURL := dead.URL
			dead.Close()
			ch := mustChannel(t, raw)
			if name == "smtp" {
				ch.mailSend = func(string, []string, []byte) error { return errors.New("dial: " + leak + " refused") }
			} else {
				ch.override = deadURL
			}
			err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)})
			if err == nil {
				t.Fatal("expected a connection error")
			}
			assertNoLeak(t, "conn error", err.Error(), leak)
			assertNoLeak(t, "name", ch.Name(), leak)

			// (b) non-2xx that echoes the request (URL, headers, body).
			rs := newRecServer(t)
			rs.reply = func(w http.ResponseWriter, r *http.Request, body []byte) {
				w.WriteHeader(500)
				fmt.Fprintf(w, "echo %s %v %s", r.URL.String(), r.Header, body)
			}
			ch = mustChannel(t, raw)
			if name == "smtp" {
				ch.mailSend = func(string, []string, []byte) error { return errors.New("535 bad credentials for " + leak) }
			} else {
				ch.override = rs.URL
			}
			err = ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)})
			if err == nil {
				t.Fatal("expected an HTTP error")
			}
			assertNoLeak(t, "http error", err.Error(), leak)
			if name != "smtp" && !strings.Contains(err.Error(), "500") {
				t.Errorf("error should carry the status: %v", err)
			}
		})
	}
}

func assertNoLeak(t *testing.T, what, s, leak string) {
	t.Helper()
	if strings.Contains(s, leak) {
		t.Errorf("%s leaks the secret: %q", what, s)
	}
}

// ---- failures stay urgent ---------------------------------------------------

func jsonField(t *testing.T, body, key string) any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("body not JSON: %v: %s", err, body)
	}
	return m[key]
}

func TestShoutrrrFailureUrgencyForced(t *testing.T) {
	fail := testEvent(types.ActionRolledBack, types.RiskSafe)
	calm := testEvent(types.ActionAutoUpdated, types.RiskSafe)
	cases := []struct {
		name, url string
		check     func(t *testing.T, r recorded, failure bool)
	}{
		{"ntfy", "ntfy://h.example.com/topic1?priority=min", func(t *testing.T, r recorded, f bool) {
			want := 1.0
			if f {
				want = 5
			}
			if jsonField(t, r.Body, "priority") != want {
				t.Errorf("ntfy priority = %v want %v", jsonField(t, r.Body, "priority"), want)
			}
		}},
		{"gotify", "gotify://h.example.com/" + tokGotify + "?priority=0", func(t *testing.T, r recorded, f bool) {
			p := jsonField(t, r.Body, "priority").(float64)
			if f && p != 10 || !f && p != 0 {
				t.Errorf("gotify priority = %v (failure=%v)", p, f)
			}
		}},
		{"pushover", "pushover://shoutrrr:" + tokPushApp + "@" + keyPushUser + "/?priority=-2", func(t *testing.T, r recorded, f bool) {
			want := "priority=-2"
			if f {
				want = "priority=1"
			}
			if !strings.Contains(r.Body, want) {
				t.Errorf("pushover body %q lacks %s", r.Body, want)
			}
		}},
		{"telegram", "telegram://" + tokTG + "@telegram?chats=1&notification=no", func(t *testing.T, r recorded, f bool) {
			if jsonField(t, r.Body, "disable_notification") != !f {
				t.Errorf("telegram disable_notification = %v (failure=%v)", jsonField(t, r.Body, "disable_notification"), f)
			}
		}},
		{"discord", "discord://" + tokDiscord + "@" + idDiscord + "?color=0x00ff00", func(t *testing.T, r recorded, f bool) {
			emb := jsonField(t, r.Body, "embeds").([]any)[0].(map[string]any)
			want := float64(0x00ff00)
			if f {
				want = 0xd60510
			}
			if emb["color"] != want {
				t.Errorf("discord color = %v want %v", emb["color"], want)
			}
		}},
	}
	for _, c := range cases {
		for _, f := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/failure=%v", c.name, f), func(t *testing.T) {
				rs := newRecServer(t)
				ch := mustChannel(t, c.url)
				ch.override = rs.URL
				ev := calm
				if f {
					ev = fail
				}
				if err := ch.Notify(context.Background(), []Event{ev}); err != nil {
					t.Fatal(err)
				}
				c.check(t, rs.last(t), f)
			})
		}
	}
	// Blocked-by-trust-gate and failed are failures too; BREAKING-risk blocked is not.
	for _, a := range []types.UpdateAction{types.ActionFailed, types.ActionBlocked} {
		rs := newRecServer(t)
		ch := mustChannel(t, "ntfy://h.example.com/topic1?priority=min")
		ch.override = rs.URL
		_ = ch.Notify(context.Background(), []Event{testEvent(a, types.RiskSafe)})
		if jsonField(t, rs.last(t).Body, "priority") != 5.0 {
			t.Errorf("action %s must be priority 5", a)
		}
	}
}

// ---- service behaviours -----------------------------------------------------

func TestShoutrrrTelegramParseModeRetry(t *testing.T) {
	rs := newRecServer(t)
	n := 0
	rs.reply = func(w http.ResponseWriter, r *http.Request, body []byte) {
		n++
		if n == 1 {
			w.WriteHeader(400)
			_, _ = w.Write([]byte("can't parse entities"))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
	ch := mustChannel(t, "telegram://"+tokTG+"@telegram?chats=1&parsemode=HTML")
	ch.override = rs.URL
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err != nil {
		t.Fatalf("retry without parse_mode should deliver: %v", err)
	}
	if n != 2 || jsonField(t, rs.last(t).Body, "parse_mode") != nil {
		t.Errorf("calls=%d last body=%s", n, rs.last(t).Body)
	}
}

func TestShoutrrrSlackBotAPIError(t *testing.T) {
	rs := newRecServer(t)
	rs.reply = func(w http.ResponseWriter, r *http.Request, body []byte) {
		_, _ = w.Write([]byte(`{"ok":false,"error":"channel_not_found"}`))
	}
	ch := mustChannel(t, "slack://xox"+tokSlackBot+"@C0123")
	ch.override = rs.URL
	err := ch.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)})
	if err == nil || !strings.Contains(err.Error(), "channel_not_found") {
		t.Fatalf("want slack API error, got %v", err)
	}
}

func TestShoutrrrMultipleEventsAndChats(t *testing.T) {
	rs := newRecServer(t)
	ch := mustChannel(t, "telegram://"+tokTG+"@telegram?chats=1,2")
	ch.override = rs.URL
	evs := []Event{testEvent(types.ActionNeedsReview, types.RiskReview), testEvent(types.ActionFailed, types.RiskReview)}
	if err := ch.Notify(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	if len(rs.reqs) != 4 {
		t.Errorf("requests = %d, want 4", len(rs.reqs))
	}
	// One failing chat does not stop the others, and errors are joined.
	rs2 := newRecServer(t)
	rs2.reply = func(w http.ResponseWriter, r *http.Request, b []byte) { w.WriteHeader(500) }
	ch = mustChannel(t, "telegram://"+tokTG+"@telegram?chats=1,2")
	ch.override = rs2.URL
	if err := ch.Notify(context.Background(), evs[:1]); err == nil || len(rs2.reqs) != 2 {
		t.Errorf("err=%v reqs=%d", err, len(rs2.reqs))
	}
}

func TestShoutrrrSMTPSubjectAndHeaderInjection(t *testing.T) {
	ch := mustChannel(t, "smtp://mail.example.com/?from=a@example.com&to=b@example.com&subject=Fixed%0D%0ABcc:%20x@example.com")
	var msg string
	ch.mailSend = func(_ string, _ []string, m []byte) error { msg = string(m); return nil }
	ch.now = func() time.Time { return time.Unix(0, 0).UTC() }
	_ = ch.Notify(context.Background(), []Event{testEvent(types.ActionAutoUpdated, types.RiskSafe)})
	if !strings.Contains(msg, "Subject: Fixed Bcc: x@example.com\r\n") || strings.Contains(msg, "\r\nBcc:") {
		t.Errorf("subject handling/injection:\n%s", msg)
	}
	// A failure keeps its own title even though subject= is set.
	_ = ch.Notify(context.Background(), []Event{testEvent(types.ActionRolledBack, types.RiskSafe)})
	if !strings.Contains(msg, "Subject: ROLLBACK: web") {
		t.Errorf("failure subject lost:\n%s", msg)
	}
	ch.mailSend = func(string, []string, []byte) error { return errors.New("boom") }
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionAutoUpdated, types.RiskSafe)}); err == nil {
		t.Error("send error must surface")
	}
}

// fakeSMTP is a minimal plaintext SMTP server for exercising smtpDeliver.
func fakeSMTP(t *testing.T, rejectData bool) (addr string, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	got = make(chan string, 1)
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		fmt.Fprint(c, "220 fake ESMTP\r\n")
		var data strings.Builder
		inData := false
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			chunk := string(buf[:n])
			if inData {
				data.WriteString(chunk)
				if strings.HasSuffix(data.String(), "\r\n.\r\n") {
					inData = false
					got <- data.String()
					if rejectData {
						fmt.Fprint(c, "554 no\r\n")
					} else {
						fmt.Fprint(c, "250 ok\r\n")
					}
				}
				continue
			}
			for _, line := range strings.Split(strings.TrimSpace(chunk), "\r\n") {
				switch {
				case strings.HasPrefix(line, "EHLO"):
					fmt.Fprint(c, "250 fake\r\n")
				case strings.HasPrefix(line, "DATA"):
					fmt.Fprint(c, "354 go\r\n")
					inData = true
				case strings.HasPrefix(line, "QUIT"):
					fmt.Fprint(c, "221 bye\r\n")
					return
				default:
					fmt.Fprint(c, "250 ok\r\n")
				}
			}
		}
	}()
	return ln.Addr().String(), got
}

func TestShoutrrrSMTPRealTransport(t *testing.T) {
	addr, got := fakeSMTP(t, false)
	ch := mustChannel(t, "smtp://"+addr+"/?from=a@example.com&to=b@example.com&encryption=None")
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	select {
	case m := <-got:
		if !strings.Contains(m, "Subject: Update FAILED: web") {
			t.Errorf("message: %s", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server saw no message")
	}
	addr, _ = fakeSMTP(t, true)
	ch = mustChannel(t, "smtp://"+addr+"/?from=a@example.com&to=b@example.com&encryption=None")
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err == nil {
		t.Error("rejected DATA must be an error")
	}
	// ExplicitTLS against a server without STARTTLS fails closed.
	addr, _ = fakeSMTP(t, false)
	ch = mustChannel(t, "smtp://"+addr+"/?from=a@example.com&to=b@example.com&encryption=ExplicitTLS")
	if err := ch.Notify(context.Background(), []Event{testEvent(types.ActionFailed, types.RiskReview)}); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("want STARTTLS error, got %v", err)
	}
}

func TestLoginAuth(t *testing.T) {
	a := &loginAuth{"u", "p", "h"}
	if _, _, err := a.Start(smtpInfo(false, "mail.example.com")); err == nil {
		t.Error("must refuse LOGIN on clear channel")
	}
	if _, _, err := a.Start(smtpInfo(true, "mail.example.com")); err != nil {
		t.Error(err)
	}
	for ch, want := range map[string]string{"Username:": "u", "Password:": "p"} {
		b, err := a.Next([]byte(ch), true)
		if err != nil || string(b) != want {
			t.Errorf("%s -> %q %v", ch, b, err)
		}
	}
	if _, err := a.Next([]byte("what"), true); err == nil {
		t.Error("unexpected challenge")
	}
	if b, err := a.Next(nil, false); b != nil || err != nil {
		t.Error("final step")
	}
}

func TestShoutrrrTimeoutAndHTTPS(t *testing.T) {
	ch := mustChannel(t, "ntfy://h.example.com/topic1")
	if ch.client.Timeout != 15*time.Second {
		t.Errorf("timeout = %v", ch.client.Timeout)
	}
	// Default scheme is https; http only on explicit opt-out.
	for raw, want := range map[string]string{
		"gotify://h.example.com/t":                "https",
		"gotify://h.example.com/t?disabletls=yes": "http",
		"generic://h.example.com/p":               "https",
		"generic+http://h.example.com/p":          "http",
	} {
		var gotScheme string
		c := mustChannel(t, raw)
		c.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotScheme = r.URL.Scheme
			return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
		})}
		if err := c.Notify(context.Background(), []Event{testEvent(types.ActionNeedsReview, types.RiskReview)}); err != nil {
			t.Fatal(err)
		}
		if gotScheme != want {
			t.Errorf("%s: scheme %s want %s", raw, gotScheme, want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// ---- config wiring ----------------------------------------------------------

func TestValidateShoutrrrAndFromConfig(t *testing.T) {
	c := &config.Config{}
	if err := ValidateShoutrrr(nil); err != nil {
		t.Fatal(err)
	}
	c.Notifications.Shoutrrr = config.ShoutrrrConfig{URLs: []string{"matrix://x"}}
	if err := ValidateShoutrrr(c); err != nil {
		t.Fatalf("disabled block must not be validated: %v", err)
	}
	c.Notifications.Shoutrrr.Enabled = true
	err := ValidateShoutrrr(c)
	if err == nil || !strings.Contains(err.Error(), `"matrix"`) || strings.Contains(err.Error(), "x://") {
		t.Fatalf("unknown scheme: %v", err)
	}
	c.Notifications.Shoutrrr.URLs = nil
	if err := ValidateShoutrrr(c); err == nil || !strings.Contains(err.Error(), "no urls") {
		t.Errorf("enabled with no urls: %v", err)
	}
	c.Notifications.Shoutrrr = config.ShoutrrrConfig{Enabled: true, URLs: []string{"ntfy://h.example.com/topic1", "gotify://h.example.com/tok"}, MinLevel: "breaking"}
	c.Notifications.Shoutrrr.Templates.Body = "{{ .Nope"
	if err := ValidateShoutrrr(c); err == nil || !strings.Contains(err.Error(), "body template") {
		t.Errorf("bad template: %v", err)
	}
	c.Notifications.Shoutrrr.Templates.Body = ""
	if err := ValidateShoutrrr(c); err != nil {
		t.Fatal(err)
	}
	ns, err := FromConfig(c)
	if err != nil || len(ns) != 2 {
		t.Fatalf("FromConfig = %d, %v", len(ns), err)
	}
	if ns[0].Name() != "shoutrrr[0]:ntfy" || ns[1].Name() != "shoutrrr[1]:gotify" || ns[0].MinLevel() != types.RiskBreaking {
		t.Errorf("names/min: %s %s %v", ns[0].Name(), ns[1].Name(), ns[0].MinLevel())
	}
	// FromConfig keeps its partial-success contract for shoutrrr too.
	c.Notifications.Shoutrrr.URLs = append(c.Notifications.Shoutrrr.URLs, "bogus://x")
	ns, err = FromConfig(c)
	if err == nil || len(ns) != 2 {
		t.Errorf("partial success: %d %v", len(ns), err)
	}
}

func smtpInfo(tlsOn bool, name string) *smtp.ServerInfo {
	return &smtp.ServerInfo{Name: name, TLS: tlsOn}
}
