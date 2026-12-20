package notifier

import (
	"context"
	"strings"
	"testing"
	"text/template"
	"unicode/utf8"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

func TestShoutrrrTemplateRendersEveryEventType(t *testing.T) {
	tm, err := newShoutrrrTemplates(
		`[{{ upper .Action }}/{{ .Risk }}] {{ .Container }}{{ if .Failure }} !!{{ end }}`,
		`{{ .Image }} {{ .From }}->{{ .To }} {{ .Stack }} {{ .Rationale }} {{ truncate 5 .Changelog }} {{ default "none" .Security }}`)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range SampleEvents() {
		title, body, note := tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
		if note != nil {
			t.Errorf("%s: %v", e.Action, note)
		}
		if !strings.Contains(title, "["+strings.ToUpper(e.Action.String())+"/") || e.IsFailure() != strings.HasPrefix(title, strings.SplitN(titleFor(e), ": ", 2)[0]) || !strings.Contains(body, "registry.example.com/app/web:1.2 1.2.3->1.2.4") {
			t.Errorf("%s: title=%q body=%q", e.Action, title, body)
		}
		if e.IsFailure() != strings.HasSuffix(title, "!!") {
			t.Errorf("%s: failure marker wrong: %q", e.Action, title)
		}
		seen[e.Action.String()] = true
	}
	for _, a := range []string{"auto-updated", "needs-review", "blocked", "rolled-back", "failed", "skipped", "stack-skipped"} {
		if !seen[a] {
			t.Errorf("no sample event for action %s", a)
		}
	}
	// Both the BREAKING-blocked and the trust-gate-blocked variants exist.
	var failures int
	for _, e := range SampleEvents() {
		if e.IsFailure() {
			failures++
		}
	}
	if failures != 3 {
		t.Errorf("failure samples = %d, want 3 (rolled-back, failed, gate-blocked)", failures)
	}
}

func TestShoutrrrTemplateDefaults(t *testing.T) {
	e := testEvent(types.ActionAutoUpdated, types.RiskSafe)
	title, body, note := (*shoutrrrTemplates)(nil).render(e, shoutrrrLimits{Title: 200, Body: 2000})
	if note != nil || title != titleFor(e) || body != ntfyBodyFor(e) {
		t.Errorf("default render differs: %q %q %v", title, body, note)
	}
	if tm, err := newShoutrrrTemplates("", "  "); tm != nil || err != nil {
		t.Errorf("empty templates = %v, %v", tm, err)
	}
}

func TestShoutrrrTemplateStartupErrors(t *testing.T) {
	for name, c := range map[string]struct{ title, body, want string }{
		"syntax":        {"{{ .Container", "", "title template"},
		"unknown func":  {"", "{{ env \"HOME\" }}", "body template"},
		"unknown field": {"", "{{ .Nope }}", "does not execute"},
		"too long":      {"", strings.Repeat("x", maxTemplateText+1), "longer than"},
	} {
		if _, err := newShoutrrrTemplates(c.title, c.body); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestShoutrrrTemplateRuntimeFailureFallsBackAndStillDelivers(t *testing.T) {
	// index out of range only fails at execution time for some data.
	_, err := newShoutrrrTemplates(`{{ slice .Container 0 99 }}`, `{{ if .Failure }}{{ .Nope }}{{ end }}`)
	if err == nil {
		t.Fatal("dry run should already catch this")
	}
	// Build one that passes the dry run but fails on real data.
	tm, err := newShoutrrrTemplates(`{{ if eq .Container "web" }}ok{{ else }}{{ slice .Container 0 99 }}{{ end }}`, ``)
	if err != nil {
		t.Fatal(err)
	}
	e := testEvent(types.ActionRolledBack, types.RiskSafe)
	e.Container = "other"
	title, body, note := tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
	if note == nil || title != titleFor(e) || body == "" {
		t.Errorf("fallback: %q %q %v", title, body, note)
	}

	rs := newRecServer(t)
	ch := mustChannel(t, "ntfy://h.example.com/topic1")
	ch.override = rs.URL
	ch.tmpl = tm
	if err := ch.Notify(context.Background(), []Event{e}); err != nil {
		t.Fatalf("a broken template must not stop delivery: %v", err)
	}
	if jsonField(t, rs.last(t).Body, "title") != titleFor(e) {
		t.Errorf("default title not sent: %s", rs.last(t).Body)
	}
	_, _, rerr := ch.RenderEvent(e)
	if rerr == nil {
		t.Error("RenderEvent must report the template problem")
	}
}

func TestShoutrrrTemplateEmptyOutputFallsBack(t *testing.T) {
	tm, err := newShoutrrrTemplates(`{{ if .Failure }}{{ end }}`, `{{ if .Failure }}{{ end }}`)
	if err != nil {
		t.Fatal(err)
	}
	e := testEvent(types.ActionFailed, types.RiskReview)
	title, body, note := tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
	if note == nil || title != titleFor(e) || !strings.Contains(body, e.Rationale) {
		t.Errorf("%q %q %v", title, body, note)
	}
}

func TestShoutrrrFailureRationaleAlwaysPresent(t *testing.T) {
	tm, err := newShoutrrrTemplates("", `just {{ .Container }}`)
	if err != nil {
		t.Fatal(err)
	}
	e := testEvent(types.ActionRolledBack, types.RiskSafe)
	e.Rationale = "health check failed: exit 1"
	_, body, _ := tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
	if !strings.Contains(body, e.Rationale) || !strings.HasPrefix(body, "just web") {
		t.Errorf("rationale not appended: %q", body)
	}
	// Already present: not duplicated.
	tm, _ = newShoutrrrTemplates("", `{{ .Rationale }}`)
	_, body, _ = tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
	if strings.Count(body, e.Rationale) != 1 {
		t.Errorf("duplicated: %q", body)
	}
	// Non-failure events do not get it forced.
	ok := testEvent(types.ActionAutoUpdated, types.RiskSafe)
	tm, _ = newShoutrrrTemplates("", `just {{ .Container }}`)
	if _, b, _ := tm.render(ok, shoutrrrLimits{Title: 100, Body: 1000}); strings.Contains(b, ok.Rationale) {
		t.Errorf("non-failure got rationale: %q", b)
	}
	// Long user body is truncated so the rationale survives the cap.
	tm, _ = newShoutrrrTemplates("", strings.Repeat("é", 500))
	_, body, _ = tm.render(e, shoutrrrLimits{Title: 100, Body: 100})
	if !utf8.ValidString(body) || utf8.RuneCountInString(body) > 100 || !strings.HasSuffix(body, e.Rationale) {
		t.Errorf("cap: %d runes %q", utf8.RuneCountInString(body), body)
	}
	e.Rationale = strings.Repeat("ü", 300)
	_, body, _ = tm.render(e, shoutrrrLimits{Title: 100, Body: 50})
	if utf8.RuneCountInString(body) > 50 || !utf8.ValidString(body) {
		t.Errorf("huge rationale cap: %d", utf8.RuneCountInString(body))
	}
}

func TestShoutrrrServiceLimits(t *testing.T) {
	long := strings.Repeat("日", 6000)
	for url, lim := range map[string]shoutrrrLimits{
		"discord://" + tokDiscord + "@" + idDiscord:                   {256, 2000, false},
		"telegram://" + tokTG + "@telegram?chats=1":                   {256, 3800, true},
		"pushover://shoutrrr:" + tokPushApp + "@" + keyPushUser + "/": {250, 1024, false},
	} {
		ch := mustChannel(t, url)
		if ch.limits != lim {
			t.Errorf("%s limits = %v want %v", ch.Name(), ch.limits, lim)
		}
		tm, _ := newShoutrrrTemplates(long, long)
		title, body, _ := tm.render(testEvent(types.ActionAutoUpdated, types.RiskSafe), ch.limits)
		if sizeOf(title, lim.UTF16) > lim.Title || sizeOf(body, lim.UTF16) > lim.Body || !utf8.ValidString(title+body) {
			t.Errorf("%s: caps exceeded", ch.Name())
		}
	}
	if truncRunes("abc", 0) != "abc" || truncRunes("abcdef", 1) != "a" || truncRunes("abcdef", 3) != "ab…" {
		t.Error("truncRunes edge cases")
	}
}

func TestShoutrrrTemplateOutputBounded(t *testing.T) {
	e := testEvent(types.ActionNeedsReview, types.RiskReview)
	e.Changelog = strings.Repeat("c", 100000)
	if v := newShoutrrrView(e); utf8.RuneCountInString(v.Changelog) > maxViewText {
		t.Errorf("changelog not bounded: %d", len(v.Changelog))
	}
	// Output over the cap is an execution error (then the default is used).
	tm := &shoutrrrTemplates{}
	var err error
	tm.body, err = parseForTest(`{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}{{ .Changelog }}`)
	if err != nil {
		t.Fatal(err)
	}
	_, body, note := tm.render(e, shoutrrrLimits{Title: 100, Body: 1000})
	if note == nil || !strings.Contains(note.Error(), "too long") || body != ntfyBodyFor(e) {
		t.Errorf("cap: note=%v", note)
	}
}

func TestShoutrrrTemplateFuncs(t *testing.T) {
	tm, err := newShoutrrrTemplates("", `{{ lower "AB" }}|{{ upper "ab" }}|{{ trim "  x " }}|{{ trimPrefix "a" "abc" }}|{{ trimSuffix "c" "abc" }}|{{ contains "b" "abc" }}|{{ hasPrefix "a" "abc" }}|{{ hasSuffix "c" "abc" }}|{{ replace "b" "z" "abc" }}|{{ quote "q" }}|{{ default "d" "" }}|{{ default "d" "v" }}|{{ truncate 2 "abcd" }}`)
	if err != nil {
		t.Fatal(err)
	}
	_, body, note := tm.render(testEvent(types.ActionAutoUpdated, types.RiskSafe), shoutrrrLimits{Title: 50, Body: 500})
	if note != nil || body != `ab|AB|x|bc|ab|true|true|true|azc|"q"|d|v|a…` {
		t.Errorf("funcs: %q %v", body, note)
	}
}

// parseForTest parses src with the production func map (tests only).
func parseForTest(src string) (*template.Template, error) {
	return template.New("t").Funcs(shoutrrrFuncs).Parse(src)
}
