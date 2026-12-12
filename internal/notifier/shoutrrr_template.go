package notifier

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"
	"time"

	"github.com/ranklancer/bulwark/pkg/types"
)

// ShoutrrrView is the only data a user template sees: plain event fields.
// It never carries the channel URL, tokens or config. Long free-text fields
// are bounded.
type ShoutrrrView struct {
	Container      string
	ContainerID    string
	Image          string
	Stack          string
	Risk           string
	Action         string
	From           string
	To             string
	Kind           string
	Confidence     string
	Rationale      string
	ReleaseURL     string
	Changelog      string
	NotesSource    string
	Timestamp      string
	Security       string
	Synthetic      bool
	Failure        bool
	DefaultTitle   string
	DefaultBody    string
	MonitorOnly    bool
	LocalDigest    string
	RegistryDigest string
}

const (
	maxViewText     = 4000
	maxTemplateOut  = 64 * 1024
	maxTemplateText = 8 * 1024
)

func newShoutrrrView(e Event) ShoutrrrView {
	return ShoutrrrView{
		Container: e.Container, ContainerID: e.ContainerID, Image: e.Image,
		Stack: e.ComposeProject, Risk: e.Risk.String(), Action: e.Action.String(),
		From: e.From, To: e.To, Kind: e.Kind.String(), Confidence: e.Confidence.String(),
		Rationale:  truncRunes(e.Rationale, maxViewText),
		ReleaseURL: e.ReleaseURL, Changelog: truncRunes(e.Changelog, maxViewText),
		NotesSource: e.NotesSource, Timestamp: eventTimestamp(e),
		Security: e.SecurityLine(), Synthetic: e.Synthetic, Failure: e.IsFailure(),
		DefaultTitle: titleFor(e), DefaultBody: ntfyBodyFor(e),
		MonitorOnly: e.MonitorOnly, LocalDigest: e.LocalDigest, RegistryDigest: e.RegistryDigest,
	}
}

// shoutrrrFuncs are pure string helpers: no env, file, network or time access.
var shoutrrrFuncs = template.FuncMap{
	"upper":      strings.ToUpper,
	"lower":      strings.ToLower,
	"trim":       strings.TrimSpace,
	"trimPrefix": func(p, s string) string { return strings.TrimPrefix(s, p) },
	"trimSuffix": func(p, s string) string { return strings.TrimSuffix(s, p) },
	"contains":   func(sub, s string) bool { return strings.Contains(s, sub) },
	"hasPrefix":  func(p, s string) bool { return strings.HasPrefix(s, p) },
	"hasSuffix":  func(p, s string) bool { return strings.HasSuffix(s, p) },
	"replace":    func(old, new, s string) string { return strings.ReplaceAll(s, old, new) },
	"truncate":   func(n int, s string) string { return truncRunes(s, n) },
	"default": func(def, s string) string {
		if s == "" {
			return def
		}
		return s
	},
	"quote": func(s string) string { return fmt.Sprintf("%q", s) },
}

type shoutrrrTemplates struct {
	title, body *template.Template
}

func (t *shoutrrrTemplates) any() bool { return t != nil && (t.title != nil || t.body != nil) }

// newShoutrrrTemplates parses the user templates (empty = default) and dry-runs
// them against a sample event of every action so syntax and field-name typos
// fail at startup.
func newShoutrrrTemplates(title, body string) (*shoutrrrTemplates, error) {
	t := &shoutrrrTemplates{}
	var errs []error
	parse := func(name, src string) *template.Template {
		if strings.TrimSpace(src) == "" {
			return nil
		}
		if len(src) > maxTemplateText {
			errs = append(errs, fmt.Errorf("%s template is longer than %d bytes", name, maxTemplateText))
			return nil
		}
		tm, err := template.New(name).Funcs(shoutrrrFuncs).Option("missingkey=error").Parse(src)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s template: %w", name, err))
			return nil
		}
		return tm
	}
	t.title = parse("title", title)
	t.body = parse("body", body)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if !t.any() {
		return nil, nil
	}
	for _, e := range SampleEvents() {
		for name, tm := range map[string]*template.Template{"title": t.title, "body": t.body} {
			if tm == nil {
				continue
			}
			if _, err := execTemplate(tm, newShoutrrrView(e)); err != nil {
				errs = append(errs, fmt.Errorf("%s template does not execute for action %s: %w", name, e.Action, err))
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return t, nil
}

type cappedBuffer struct{ bytes.Buffer }

var errTemplateTooLong = errors.New("template output too long")

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxTemplateOut {
		return 0, errTemplateTooLong
	}
	return b.Buffer.Write(p)
}

func execTemplate(tm *template.Template, v ShoutrrrView) (string, error) {
	var b cappedBuffer
	if err := tm.Execute(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

// render returns the title and body to send for e, capped to limits. The
// returned error is a note that a user template failed or rendered empty and
// the built-in default was used instead; the text is always usable.
func (t *shoutrrrTemplates) render(e Event, lim shoutrrrLimits) (title, body string, note error) {
	v := newShoutrrrView(e)
	title, body = v.DefaultTitle, v.DefaultBody
	var errs []error
	if t != nil {
		if t.title != nil {
			out, err := execTemplate(t.title, v)
			out = strings.TrimSpace(out)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("title template (action %s): %w", e.Action, err))
			case out == "":
				errs = append(errs, fmt.Errorf("title template (action %s) rendered empty", e.Action))
			default:
				title = oneLine(out)
			}
		}
		if t.body != nil {
			out, err := execTemplate(t.body, v)
			out = strings.TrimSpace(out)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("body template (action %s): %w", e.Action, err))
			case out == "":
				errs = append(errs, fmt.Errorf("body template (action %s) rendered empty", e.Action))
			default:
				body = out
			}
		}
	}
	title = truncRunes(title, lim.Title)
	body = fitBody(body, e, lim.Body)
	return title, body, errors.Join(errs...)
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// fitBody caps body to limit runes. For failure events the Rationale (the
// already-scrubbed failure reason) is guaranteed to survive: it is appended
// when the user's text lacks it and the user text is truncated to make room.
func fitBody(body string, e Event, limit int) string {
	if !e.IsFailure() || e.Rationale == "" || strings.Contains(body, e.Rationale) {
		return truncRunes(body, limit)
	}
	rat := truncRunes(e.Rationale, limit)
	room := limit - len([]rune(rat)) - 2
	if room <= 0 {
		return rat
	}
	return truncRunes(body, room) + "\n\n" + rat
}

// SampleEvents returns one synthetic event per update action (including the
// failure-class ones), used by template validation and `notify-test --render`.
func SampleEvents() []Event {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	base := Event{
		Container: "web", ContainerID: "0123456789ab", Image: "registry.example.com/app/web:1.2",
		ComposeProject: "shop", Risk: types.RiskReview, From: "1.2.3", To: "1.2.4",
		Kind: types.ChangePatch, Confidence: types.ConfidenceHigh,
		Rationale:  "sample rationale",
		ReleaseURL: "https://example.com/notes", Changelog: "sample changelog",
		Timestamp: now, Synthetic: true,
	}
	type spec struct {
		a types.UpdateAction
		r types.RiskLevel
		x string
	}
	specs := []spec{
		{types.ActionAutoUpdated, types.RiskSafe, "updated and healthy"},
		{types.ActionNeedsReview, types.RiskReview, "needs your approval"},
		{types.ActionBlocked, types.RiskBreaking, "breaking change detected"},
		{types.ActionBlocked, types.RiskSafe, "held by the deploy-time trust gate"},
		{types.ActionRolledBack, types.RiskSafe, "health check failed; rolled back"},
		{types.ActionFailed, types.RiskReview, "apply failed: pull error"},
		{types.ActionSkipped, types.RiskSafe, "skipped"},
		{types.ActionStackSkipped, types.RiskReview, "stack skipped"},
	}
	out := make([]Event, 0, len(specs))
	for _, s := range specs {
		e := base
		e.Action, e.Risk, e.Rationale = s.a, s.r, s.x
		out = append(out, e)
	}
	return out
}
