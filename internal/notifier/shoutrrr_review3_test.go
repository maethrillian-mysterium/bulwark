package notifier

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func TestShoutrrrFragmentRejectedEverywhere(t *testing.T) {
	for _, raw := range []string{
		"ntfy://ntfy.example.com/topic?token=tkABC#DEFsecret",
		"ntfy://ntfy.example.com/topic#frag",
		"gotify://h.example.com/pathtok#Rest",
		"generic://h.example.com/hook#Part2",
		"generic://h.example.com/hook?@X-Key=abc#def",
		"generic+https://h.example.com/hook?$k=abc#def",
		"discord://tok@123#x",
		"slack://xoxb:1-2-abc@general#x",
		"pushover://shoutrrr:apptok@userkey/#x",
		"telegram://1:2@telegram?chats=123#x",
		"smtp://u:p@example.com/?from=a@example.com&to=b@example.com#x",
		"ntfy://ntfy.example.com/topic#",
	} {
		_, err := parseShoutrrr(0, raw, types.RiskReview, nil)
		if err == nil || !strings.Contains(err.Error(), "'#' must be percent-encoded as %23") {
			t.Errorf("%q: want fragment error, got %v", raw, err)
			continue
		}
		for _, frag := range []string{"DEFsecret", "tkABC", "Part2", "frag", "abc", "def"} {
			if strings.Contains(err.Error(), frag) {
				t.Errorf("%q: error echoes %q: %v", raw, frag, err)
			}
		}
	}
	// An encoded %23 is a normal character and keeps the whole credential.
	ch, err := parseShoutrrr(0, "ntfy://ntfy.example.com/topic?token=tkABC%23DEFsecret", types.RiskReview, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ch.secrets, "|"); !strings.Contains(got, "tkABC#DEFsecret") {
		t.Errorf("token truncated: %q", got)
	}
}

func TestShoutrrrUnknownParamListsSupportedWithoutEchoing(t *testing.T) {
	_, err := parseShoutrrr(0, "ntfy://h.example.com/topic1?token=Qz9SECRETzz&tail", types.RiskReview, nil)
	if err == nil {
		t.Fatal("want error")
	}
	for _, bad := range []string{"tail", "Qz9", "did you mean"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("error contains %q: %v", bad, err)
		}
	}
	if !strings.Contains(err.Error(), "an unknown parameter is present (supported: click, disabletls, icon, markdown, priority, scheme, tags, token)") {
		t.Errorf("error: %v", err)
	}
	// A documented-but-unsupported key is still named.
	_, err = parseShoutrrr(0, "ntfy://h.example.com/topic1?title=x", types.RiskReview, nil)
	if err == nil || !strings.Contains(err.Error(), `parameter "title" is not supported`) {
		t.Errorf("known param: %v", err)
	}
}

func TestShoutrrrUrgentBypassesThreads(t *testing.T) {
	run := func(raw string, e Event) recorded {
		rs := newRecServer(t)
		ch := mustChannel(t, raw)
		ch.override = rs.URL
		if err := ch.Notify(context.Background(), []Event{e}); err != nil {
			t.Fatal(err)
		}
		return rs.last(t)
	}
	slack := "slack://xox" + tokSlackBot + "@C0123?thread_ts=1700000000.0001"
	fail := run(slack, testEvent(types.ActionRolledBack, types.RiskSafe))
	if !strings.Contains(fail.Body, `"reply_broadcast":true`) || !strings.Contains(fail.Body, `"thread_ts"`) {
		t.Errorf("slack failure must broadcast the thread reply: %s", fail.Body)
	}
	if rev := run(slack, testEvent(types.ActionNeedsReview, types.RiskReview)); strings.Contains(rev.Body, "reply_broadcast") {
		t.Errorf("routine slack message must stay in the thread: %s", rev.Body)
	}
	dc := "discord://" + tokDiscord + "@" + idDiscord + "?thread_id=555"
	// Kept for failures: forum-channel webhooks reject posts without it.
	if f := run(dc, testEvent(types.ActionFailed, types.RiskReview)); !strings.Contains(f.URI, "thread_id=555") {
		t.Errorf("discord failure must keep the thread: %s", f.URI)
	}
	if r := run(dc, testEvent(types.ActionNeedsReview, types.RiskReview)); !strings.Contains(r.URI, "thread_id=555") {
		t.Errorf("routine discord message keeps the thread: %s", r.URI)
	}
}

func TestValidateShoutrrrMinLevel(t *testing.T) {
	mk := func(lvl string) *config.Config {
		c := &config.Config{}
		c.Notifications.Shoutrrr = config.ShoutrrrConfig{Enabled: true, URLs: []string{"ntfy://h.example.com/topic1"}, MinLevel: lvl}
		return c
	}
	for _, ok := range []string{"", "safe", "review", "breaking", "SAFE", "Review", "Breaking"} {
		if err := ValidateShoutrrr(mk(ok)); err != nil {
			t.Errorf("min_level %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"high", "critical", "reveiw", "none"} {
		err := ValidateShoutrrr(mk(bad))
		if err == nil || !strings.Contains(err.Error(), "min_level") {
			t.Errorf("min_level %q should fail: %v", bad, err)
		}
	}
}

func TestSMTPDeliverHonoursContextDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	defer func() { close(done); ln.Close(); <-finished }()
	go func() { // accepts and never speaks
		defer close(finished)
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			<-done
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = smtpDeliver(ctx, ln.Addr().String(), "localhost", "none", nil, "a@example.com", []string{"b@example.com"}, []byte("x"))
	if err == nil {
		t.Fatal("want error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("smtpDeliver ignored the ctx deadline: took %v", d)
	}
}

func TestShoutrrrScrubEncodedForms(t *testing.T) {
	ch := &ShoutrrrChannel{secrets: []string{`pa"ss/w<rd&é`}, basicAuth: []string{"alice:s3cret!"}}
	pair := base64.StdEncoding.EncodeToString([]byte("alice:s3cret!"))
	for name, form := range map[string]string{
		"raw":       `pa"ss/w<rd&é`,
		"json":      "pa\\\"ss/w\\u003crd\\u0026é",
		"lowerpct":  `pa%22ss%2fw%3crd%26%c3%a9`,
		"upperpct":  `pa%22ss%2Fw%3Crd%26%C3%A9`,
		"basicauth": "Basic " + pair,
	} {
		got := ch.scrub("x " + form + " y")
		if strings.Contains(got, form) || (name == "basicauth" && strings.Contains(got, pair)) {
			t.Errorf("%s form not scrubbed: %q", name, got)
		}
	}
}

func TestShoutrrrScrubDoesNotCorruptConstants(t *testing.T) {
	for _, raw := range []string{
		"slack://hook:T0A1-B0C2-" + hookSecret + "@webhook",
		"slack://xox" + tokSlackBot + "@C0123",
	} {
		ch := mustChannel(t, raw)
		in := "dial tcp: lookup hooks.slack.com: xoxb hook failed"
		if got := ch.scrub(in); got != in {
			t.Errorf("constant text corrupted: %q", got)
		}
	}
	ch := mustChannel(t, "generic://h.example.com/p?template=json&$k=abcd")
	if got := ch.scrub("value abcd here"); strings.Contains(got, "abcd") {
		t.Errorf("short $extra not scrubbed: %q", got)
	}
}

func TestShoutrrrRenderEventEqualsSent(t *testing.T) {
	tm, err := newShoutrrrTemplates("{{ .Container }}", "{{ .Container }} {{ .Rationale }}")
	if err != nil {
		t.Fatal(err)
	}
	rs := newRecServer(t)
	ch, err := parseShoutrrr(0, "gotify://h.example.com/"+tokGotify, types.RiskReview, tm)
	if err != nil {
		t.Fatal(err)
	}
	ch.override = rs.URL
	e := testEvent(types.ActionNeedsReview, types.RiskReview)
	e.Container = "svc-" + tokGotify // event text that happens to contain a secret-like string
	title, body, rerr := ch.RenderEvent(e)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !strings.Contains(title, tokGotify) || !strings.Contains(body, tokGotify) {
		t.Errorf("render output was scrubbed: %q / %q", title, body)
	}
	if err := ch.Notify(context.Background(), []Event{e}); err != nil {
		t.Fatal(err)
	}
	sent := rs.last(t).Body
	if !strings.Contains(sent, tokGotify) || !strings.Contains(sent, strings.ReplaceAll(body, "\n", `\n`)) {
		t.Errorf("render differs from sent: %q vs %s", body, sent)
	}
}

func TestShoutrrrGenericDuplicateHeaders(t *testing.T) {
	_, err := parseShoutrrr(0, "generic://h.example.com/p?@X-Key=a&@x-key=b", types.RiskReview, nil)
	if err == nil || !strings.Contains(err.Error(), "duplicate @header X-Key") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "a") && strings.Contains(err.Error(), "=b") {
		t.Errorf("echoes value: %v", err)
	}
	if _, err := parseShoutrrr(0, "generic://h.example.com/p?@X-Key=a&@X-Other=b", types.RiskReview, nil); err != nil {
		t.Fatal(err)
	}
}

func TestShoutrrrTemplateErrorsDeduped(t *testing.T) {
	_, err := newShoutrrrTemplates("", "{{ index .Container 99 }}")
	if err == nil {
		t.Fatal("want error")
	}
	if n := strings.Count(err.Error(), "does not execute"); n != 1 {
		t.Errorf("same error reported %d times: %v", n, err)
	}
}
