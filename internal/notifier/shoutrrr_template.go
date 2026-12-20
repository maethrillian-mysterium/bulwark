package notifier

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"text/template"
	"text/template/parse"
	"time"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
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

// templateBudget bounds one template execution. A var so tests can shrink it.
var templateBudget = time.Second

const (
	maxViewText     = 4000
	maxTemplateOut  = 64 * 1024
	maxTemplateText = 8 * 1024
	// maxTemplateCalls bounds helper calls per template (see rejectUnsupported).
	maxTemplateCalls = 64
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

// errTemplateFuncOut is returned by any func whose result would exceed
// maxTemplateOut. Each helper takes at most a few bounded strings (fields are
// capped at maxViewText runes, results at maxTemplateOut), so no single call
// can allocate much before the check; replace checks before allocating.
var errTemplateFuncOut = errors.New("template function result too long")

func capOut(s string) (string, error) {
	if len(s) > maxTemplateOut {
		return "", errTemplateFuncOut
	}
	return s, nil
}

// capped wraps a string->string helper with the output cap.
func capped(f func(string) string) func(string) (string, error) {
	return func(s string) (string, error) { return capOut(f(s)) }
}

// shoutrrrFuncs are pure string helpers: no env, file, network or time access.
// The formatting built-ins (printf, print, html...) are rejected at parse
// time; see formattingFuncs.
var shoutrrrFuncs = template.FuncMap{
	"upper":      capped(strings.ToUpper),
	"lower":      capped(strings.ToLower),
	"trim":       strings.TrimSpace,
	"trimPrefix": func(p, s string) string { return strings.TrimPrefix(s, p) },
	"trimSuffix": func(p, s string) string { return strings.TrimSuffix(s, p) },
	"contains":   func(sub, s string) bool { return strings.Contains(s, sub) },
	"hasPrefix":  func(p, s string) bool { return strings.HasPrefix(s, p) },
	"hasSuffix":  func(p, s string) bool { return strings.HasSuffix(s, p) },
	"replace": func(old, new, s string) (string, error) {
		if old == "" {
			return "", errors.New("replace: the old string must not be empty")
		}
		n := strings.Count(s, old)
		if n == 0 {
			return s, nil
		}
		if len(s)+n*(len(new)-len(old)) > maxTemplateOut {
			return "", errTemplateFuncOut
		}
		return strings.ReplaceAll(s, old, new), nil
	},
	"truncate": func(n int, s string) (string, error) {
		if n > maxTemplateOut {
			n = maxTemplateOut
		}
		return capOut(truncRunes(s, n))
	},
	"default": func(def, s string) (string, error) {
		if s == "" {
			return capOut(def)
		}
		return capOut(s)
	},
	"quote": func(s string) (string, error) { return capOut(fmt.Sprintf("%q", s)) },
}

type shoutrrrTemplates struct {
	title, body *template.Template
	// tripped is the per-channel breaker: set once a template execution times
	// out, after which every event uses the default text (until restart), so a
	// hanging template costs one budget in total, never one per event.
	tripped atomic.Bool
}

// clone returns a copy with its own breaker (one per channel).
func (t *shoutrrrTemplates) clone() *shoutrrrTemplates {
	if t == nil {
		return nil
	}
	return &shoutrrrTemplates{title: t.title, body: t.body}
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
		if err := rejectUnsupported(tm); err != nil {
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
	// One bad template fails for most sample events with the same message;
	// report each distinct (template, error) once with the first action.
	type seenKey struct{ name, msg string }
	seen := map[seenKey]int{}
	for _, e := range SampleEvents() {
		for _, nt := range []struct {
			name string
			tm   *template.Template
		}{{"title", t.title}, {"body", t.body}} {
			if nt.tm == nil {
				continue
			}
			if _, err := execTemplate(nt.tm, newShoutrrrView(e)); err != nil {
				k := seenKey{nt.name, err.Error()}
				if seen[k]++; seen[k] == 1 {
					errs = append(errs, fmt.Errorf("%s template does not execute for action %s: %w", nt.name, e.Action, err))
				}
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

// formattingFuncs are the Go template built-ins that format arbitrary values
// (whole structs, indexed arguments, runtime-built formats). Their memory cost
// cannot be bounded before they allocate, so templates may not use them;
// fields print directly through the capped output writer instead.
var formattingFuncs = map[string]bool{
	"printf": true, "print": true, "println": true,
	"html": true, "js": true, "urlquery": true, "call": true,
}

// rejectUnsupported refuses what the flat view never needs and what makes
// execution unbounded: {{range}} (an integer range is a CPU hazard),
// {{template}}/{{block}}/{{define}} (recursion, e.g. a self-calling define,
// can run far past any output cap without writing a byte), the formatting
// built-ins, and any parse node hasNode does not know how to walk.
func rejectUnsupported(tm *template.Template) error {
	ts := tm.Templates()
	// Each helper call can allocate up to a few hundred KB; capping the number
	// of calls bounds the garbage one execution can produce.
	calls := 0
	for _, t := range ts {
		if t.Tree != nil {
			hasNode(t.Tree.Root, func(n parse.Node) bool {
				if id, ok := n.(*parse.IdentifierNode); ok && shoutrrrFuncs[id.Ident] != nil {
					calls++
				}
				return false
			})
		}
	}
	if calls > maxTemplateCalls {
		return fmt.Errorf("too many function calls in a notification template (%d, at most %d)", calls, maxTemplateCalls)
	}
	for _, t := range ts {
		// hasNode reports true for a node type it cannot descend into, so a
		// match-nothing walk returning true means an unknown construct.
		if t.Tree != nil && hasNode(t.Tree.Root, func(parse.Node) bool { return false }) {
			return errors.New("unsupported template construct in notification templates")
		}
	}
	for _, t := range ts {
		if t.Tree != nil && hasNode(t.Tree.Root, func(n parse.Node) bool { _, ok := n.(*parse.RangeNode); return ok }) {
			return errors.New("{{ range }} is not supported in notification templates")
		}
	}
	for _, t := range ts {
		if t.Tree == nil {
			continue
		}
		var bad string
		if hasNode(t.Tree.Root, func(n parse.Node) bool {
			id, ok := n.(*parse.IdentifierNode)
			if ok && formattingFuncs[id.Ident] {
				bad = id.Ident
			}
			return ok && formattingFuncs[id.Ident]
		}) {
			return fmt.Errorf("%s is not supported in notification templates (print fields directly, e.g. {{ .Container }})", bad)
		}
	}
	for _, t := range ts {
		if t.Tree == nil {
			continue
		}
		if t.Name() != tm.Name() || hasNode(t.Tree.Root, func(n parse.Node) bool { _, ok := n.(*parse.TemplateNode); return ok }) {
			return errors.New("{{ define }}, {{ template }} and {{ block }} are not supported in notification templates")
		}
	}
	return nil
}

// hasNode reports whether match holds for n or any node under it. It fails
// closed: a node type it does not know is reported as a match.
func hasNode(n parse.Node, match func(parse.Node) bool) bool {
	if n == nil || reflect.ValueOf(n).IsNil() {
		return false
	}
	if match(n) {
		return true
	}
	switch n := n.(type) {
	case *parse.ListNode:
		for _, c := range n.Nodes {
			if hasNode(c, match) {
				return true
			}
		}
	case *parse.IfNode:
		return hasNode(n.Pipe, match) || hasNode(n.List, match) || hasNode(n.ElseList, match)
	case *parse.WithNode:
		return hasNode(n.Pipe, match) || hasNode(n.List, match) || hasNode(n.ElseList, match)
	case *parse.RangeNode:
		return hasNode(n.Pipe, match) || hasNode(n.List, match) || hasNode(n.ElseList, match)
	case *parse.ActionNode:
		return hasNode(n.Pipe, match)
	case *parse.TemplateNode:
		return hasNode(n.Pipe, match)
	case *parse.PipeNode:
		for _, c := range n.Cmds {
			if hasNode(c, match) {
				return true
			}
		}
	case *parse.CommandNode:
		for _, a := range n.Args {
			if hasNode(a, match) {
				return true
			}
		}
	case *parse.ChainNode:
		// (pipeline).Field: the parenthesised pipeline runs first.
		return hasNode(n.Node, match)
	case *parse.TextNode, *parse.CommentNode, *parse.DotNode, *parse.FieldNode,
		*parse.VariableNode, *parse.IdentifierNode, *parse.StringNode,
		*parse.NumberNode, *parse.BoolNode, *parse.NilNode,
		*parse.BreakNode, *parse.ContinueNode:
		// Leaves: nothing to descend into.
	default:
		// Fail closed: a node type this walk does not know could hide a
		// banned call, so treat it as a match.
		return true
	}
	return false
}

var errTemplateTimeout = errors.New("template exceeded its time budget")

// execTemplate runs tm under templateBudget. The goroutine cannot be killed;
// on timeout it is abandoned (it owns its buffer) and the caller falls back to
// the default text.
func execTemplate(tm *template.Template, v ShoutrrrView) (string, error) {
	type result struct {
		out string
		err error
	}
	ctx, cancel := context.WithTimeout(context.Background(), templateBudget)
	defer cancel()
	ch := make(chan result, 1)
	go func() {
		var b cappedBuffer
		if err := tm.Execute(&b, v); err != nil {
			ch <- result{"", err}
			return
		}
		ch <- result{b.String(), nil}
	}()
	select {
	case r := <-ch:
		return r.out, r.err
	case <-ctx.Done():
		return "", errTemplateTimeout
	}
}

// render returns the title and body to send for e, capped to limits. The
// returned error is a note that a user template failed or rendered empty and
// the built-in default was used instead; the text is always usable.
func (t *shoutrrrTemplates) render(e Event, lim shoutrrrLimits) (title, body string, note error) {
	v := newShoutrrrView(e)
	title, body = v.DefaultTitle, v.DefaultBody
	var errs []error
	if t != nil && !t.tripped.Load() {
		if t.title != nil {
			out, err := execTemplate(t.title, v)
			out = strings.TrimSpace(out)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("title template (action %s): %w", e.Action, err))
				t.trip(&errs, err)
			case out == "":
				errs = append(errs, fmt.Errorf("title template (action %s) rendered empty", e.Action))
			default:
				title = oneLine(out)
			}
		}
		if t.body != nil && !t.tripped.Load() {
			out, err := execTemplate(t.body, v)
			out = strings.TrimSpace(out)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("body template (action %s): %w", e.Action, err))
				t.trip(&errs, err)
			case out == "":
				errs = append(errs, fmt.Errorf("body template (action %s) rendered empty", e.Action))
			default:
				body = out
			}
		}
	}
	if e.IsFailure() {
		title = withFailureMarker(title, e)
	}
	title = truncUnits(title, lim.Title, lim.UTF16)
	body = fitBody(body, e, lim.Body, lim.UTF16)
	return title, body, errors.Join(errs...)
}

// trip opens the breaker after a timeout and adds the one-time note (the
// caller logs the returned note, so this is logged exactly once).
func (t *shoutrrrTemplates) trip(errs *[]error, err error) {
	if errors.Is(err, errTemplateTimeout) && t.tripped.CompareAndSwap(false, true) {
		*errs = append(*errs, errors.New("template timed out: default text is used for all later events on this channel until restart"))
	}
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// withFailureMarker makes sure a failure title starts with the built-in
// urgency marker (ROLLBACK, Update FAILED, ...) even when a user title
// template omits it: on services with no priority field the title is the only
// signal.
func withFailureMarker(title string, e Event) string {
	marker, _, _ := strings.Cut(titleFor(e), ": ")
	if strings.HasPrefix(title, marker) {
		return title
	}
	return marker + ": " + title
}

// fitBody caps body to limit units. For failure events the Rationale (the
// failure reason) is guaranteed to survive truncation: when the body does not
// fit, the rest is cut to make room and the Rationale is placed last.
func fitBody(body string, e Event, limit int, utf16w bool) string {
	if limit <= 0 || !e.IsFailure() || e.Rationale == "" {
		return truncUnits(body, limit, utf16w)
	}
	rest := body
	if strings.Contains(body, e.Rationale) {
		if sizeOf(body, utf16w) <= limit {
			return body
		}
		rest = strings.Replace(body, e.Rationale, "", 1)
	} else if full := body + "\n\n" + e.Rationale; sizeOf(full, utf16w) <= limit {
		return full
	}
	rat := truncUnits(e.Rationale, limit, utf16w)
	room := limit - sizeOf(rat, utf16w) - 2
	if room <= 0 {
		return rat
	}
	return truncUnits(strings.TrimSpace(rest), room, utf16w) + "\n\n" + rat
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
