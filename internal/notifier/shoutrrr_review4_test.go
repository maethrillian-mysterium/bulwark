package notifier

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/pkg/types"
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

// Variadic funcs must refuse oversized arguments before formatting them.
func TestShoutrrrVariadicFuncsCheckArgsFirst(t *testing.T) {
	chunk := strings.Repeat("a", 64*1024)
	args := make([]any, 200)
	for i := range args {
		args[i] = chunk
	}
	for _, name := range []string{"print", "println", "html", "js", "urlquery"} {
		start := time.Now()
		if _, err := callFunc(t, name, args...); err == nil {
			t.Errorf("%s: oversized args accepted", name)
		}
		if d := time.Since(start); d > 50*time.Millisecond {
			t.Errorf("%s took %v: args were formatted before the check", name, d)
		}
	}
	pa := append([]any{"%s"}, args...)
	if _, err := callFunc(t, "printf", pa...); err == nil {
		t.Error("printf: oversized args accepted")
	}
	if out, err := callFunc(t, "js", "ok"); err != nil || out != "ok" {
		t.Errorf("small js call: %q %v", out, err)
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
