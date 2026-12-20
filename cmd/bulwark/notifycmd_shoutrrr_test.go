package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
)

func shoutrrrCfg(t *testing.T, url, title, body string) string {
	t.Helper()
	return writeCfg(t, "notifications:\n  shoutrrr:\n    enabled: true\n    min_level: safe\n    urls: [\""+url+"\"]\n    templates:\n      title: '"+title+"'\n      body: '"+body+"'\n")
}

func TestNotifyTestRenderExercisesTemplate(t *testing.T) {
	cfg := shoutrrrCfg(t, "generic+http://127.0.0.1:1/hook", "T[{{ .Action }}] {{ .Container }}", "B {{ .From }}->{{ .To }}")
	var out, errb bytes.Buffer
	if err := cmdNotifyTestWith([]string{"--config", cfg, "--render"}, &out, &errb, notifyTestDeps{}); err != nil {
		t.Fatalf("render: %v\n%s", err, errb.String())
	}
	s := out.String()
	for _, a := range []string{"auto-updated", "needs-review", "blocked", "rolled-back", "failed", "skipped", "stack-skipped"} {
		if !strings.Contains(s, "T["+a+"] web") {
			t.Errorf("render output lacks action %s:\n%s", a, s)
		}
	}
	if !strings.Contains(s, "body:\nB 1.2.3->1.2.4") || !strings.Contains(s, "shoutrrr[0]:generic") {
		t.Errorf("body/channel missing:\n%s", s)
	}
	if !strings.Contains(s, "title: [test] ROLLBACK: T[rolled-back] web") {
		t.Errorf("failure title lacks the urgency marker:\n%s", s)
	}
	// Failure bodies always carry the rationale even if the template omits it.
	if !strings.Contains(s, "health check failed; rolled back") {
		t.Errorf("rationale missing from failure body:\n%s", s)
	}
}

func TestNotifyTestRenderSendsNothingAndNeedsTemplate(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); hits++; mu.Unlock() }))
	defer srv.Close()
	cfg := shoutrrrCfg(t, "generic+http://"+strings.TrimPrefix(srv.URL, "http://")+"/h", "x {{ .Container }}", "y")
	var out bytes.Buffer
	if err := cmdNotifyTestWith([]string{"--config", cfg, "--render"}, &out, io.Discard, notifyTestDeps{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("--render sent %d requests", hits)
	}
	// No templates configured: nothing to render is an error, not a silent pass.
	plain := writeCfg(t, "notifications:\n  shoutrrr:\n    enabled: true\n    urls: [\"generic+http://127.0.0.1:1/h\"]\n")
	if err := cmdNotifyTestWith([]string{"--config", plain, "--render"}, io.Discard, io.Discard, notifyTestDeps{}); err == nil {
		t.Error("render with no template must say so")
	}
}

type renderFake struct{ alwaysOK }

func (renderFake) HasTemplates() bool { return true }
func (renderFake) RenderEvent(e notifier.Event) (string, string, error) {
	if e.IsFailure() {
		return "t", "b", errors.New("boom")
	}
	return "t", "b", nil
}

func TestRenderNotifyTemplatesReportsErrorsPerAction(t *testing.T) {
	var out bytes.Buffer
	err := renderNotifyTemplates([]notifier.Notifier{&renderFake{alwaysOK{name: "fake"}}}, &out)
	if err == nil || !strings.Contains(err.Error(), "3 template error") {
		t.Fatalf("want 3 template errors, got %v", err)
	}
	if strings.Count(out.String(), "ERROR: boom") != 3 {
		t.Errorf("per-action errors missing:\n%s", out.String())
	}
}

func TestNotifyTestSendsThroughShoutrrrWithTemplate(t *testing.T) {
	var gotBody string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = string(b)
		mu.Unlock()
	}))
	defer srv.Close()
	cfg := shoutrrrCfg(t, "generic+http://"+strings.TrimPrefix(srv.URL, "http://")+"/h", "TPL {{ .Container }}", "body-from-template")
	var out bytes.Buffer
	if err := cmdNotifyTestWith([]string{"--config", cfg}, &out, io.Discard, notifyTestDeps{}); err != nil {
		t.Fatalf("notify-test: %v\n%s", err, out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(gotBody, "TPL bulwark-test") || !strings.Contains(gotBody, "body-from-template") {
		t.Errorf("template not applied to the sent message: %q", gotBody)
	}
	if !strings.Contains(out.String(), "shoutrrr[0]:generic: ok") {
		t.Errorf("output: %s", out.String())
	}
}

func TestShoutrrrConfigErrorsAreStartupErrors(t *testing.T) {
	cases := map[string]struct{ urls, tmpl, want string }{
		"unknown scheme": {`matrix://u:pw@example.com/room`, "", `"matrix"`},
		"unknown param":  {`ntfy://h.example.com/topic1?bogus=1`, "", "an unknown parameter"},
		"bad template":   {`ntfy://h.example.com/topic1`, "{{ .Container", "title template"},
	}
	for name, c := range cases {
		body := "notifications:\n  shoutrrr:\n    enabled: true\n    urls: ['" + c.urls + "']\n"
		if c.tmpl != "" {
			body += "    templates:\n      title: '" + c.tmpl + "'\n"
		}
		p := writeCfg(t, body)
		for cmdName, run := range map[string]func() error{
			"notify-test": func() error {
				return cmdNotifyTestWith([]string{"--config", p}, io.Discard, io.Discard, notifyTestDeps{})
			},
			"validate-config": func() error { return cmdValidateConfig([]string{"--config", p}, io.Discard, io.Discard) },
			"run": func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return cmdRunWith([]string{"--config", p, "--no-docker", "--listen", "127.0.0.1:0"}, io.Discard, io.Discard, runDeps{Ctx: ctx})
			},
		} {
			err := run()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s/%s: error %v lacks %q", name, cmdName, err, c.want)
				continue
			}
			for _, leak := range []string{"pw@", "example.com", "u:pw"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("%s/%s: error leaks %q: %v", name, cmdName, leak, err)
				}
			}
		}
	}
}
