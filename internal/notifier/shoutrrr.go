package notifier

// Native implementation of the shoutrrr notification URL format (no shoutrrr
// dependency). Docs used as the source of truth (maintained fork):
// https://shoutrrr.nickfedor.com/v0.26.0/services/ (one page per service,
// cited above each parser below).
//
// Strictness: an unknown scheme is an error naming only the scheme; an unknown
// query parameter is named only when it is a known-unsupported shoutrrr key or
// a near-miss of a supported one (anything else could be secret text, e.g. a
// bare "?secret"). No error ever contains the URL, userinfo or a token.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ranklancer/bulwark/internal/config"
	"github.com/ranklancer/bulwark/pkg/types"
)

// shoutrrrOut is one fully rendered message handed to a service sender.
type shoutrrrOut struct {
	Title, Body string
	Event       Event
	// Urgent is true for failure-class events: the service sender must force
	// its highest-urgency delivery regardless of user URL params.
	Urgent bool
}

// shoutrrrLimits are the per-service length caps (runes, or UTF-16 units when UTF16 is set).
type shoutrrrLimits struct {
	Title, Body int
	// UTF16 makes the caps count UTF-16 code units (Telegram) instead of runes.
	UTF16 bool
}

// shoutrrrSender delivers one rendered message. Implementations build HTTP
// requests via the channel's do helper so every error is scrubbed.
type shoutrrrSender func(ctx context.Context, ch *ShoutrrrChannel, m shoutrrrOut) error

// ShoutrrrChannel is one configured shoutrrr URL.
type ShoutrrrChannel struct {
	name    string
	service string
	min     types.RiskLevel
	limits  shoutrrrLimits
	tmpl    *shoutrrrTemplates
	secrets []string
	send    shoutrrrSender
	client  *http.Client
	// override, when non-empty, replaces scheme+host of every outgoing
	// request (tests point it at httptest; never set in production).
	override string
	// reqHook, when set, sees every request before the override is applied
	// (test hook: lets golden tests record the production host).
	reqHook func(*http.Request)
	// mailSend/now are SMTP test hooks (nil in production).
	mailSend func(from string, to []string, msg []byte) error
	now      func() time.Time
}

func (c *ShoutrrrChannel) Name() string              { return c.name }
func (c *ShoutrrrChannel) MinLevel() types.RiskLevel { return c.min }

// Service returns the shoutrrr service scheme (ntfy, discord, ...).
func (c *ShoutrrrChannel) Service() string { return c.service }

// HasTemplates reports whether a user template is configured.
func (c *ShoutrrrChannel) HasTemplates() bool { return c.tmpl != nil && c.tmpl.any() }

// RenderEvent renders title and body for e exactly as Notify would send them.
// err is non-nil when a user template failed and the built-in default was
// substituted (the returned text is still what would be delivered).
func (c *ShoutrrrChannel) RenderEvent(e Event) (title, body string, err error) {
	title, body, err = c.tmpl.render(e, c.limits)
	return title, c.scrub(body), c.scrubErr(err)
}

// Notify renders and sends each event. A template failure never drops an
// event: the default text is sent and the problem is logged.
func (c *ShoutrrrChannel) Notify(ctx context.Context, events []Event) error {
	var errs []error
	for _, e := range events {
		title, body, rerr := c.tmpl.render(e, c.limits)
		if rerr != nil {
			slog.Warn("shoutrrr template failed; sent default text", "channel", c.name, "err", c.scrubErr(rerr))
		}
		m := shoutrrrOut{Title: title, Body: body, Event: e, Urgent: e.IsFailure()}
		if err := c.send(ctx, c, m); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// scrub removes every known secret (and its URL-escaped forms) from s, then
// masks generic credential shapes.
func (c *ShoutrrrChannel) scrub(s string) string {
	for _, sec := range c.secrets {
		if len(sec) < 3 {
			continue
		}
		for _, v := range []string{sec, url.QueryEscape(sec), url.PathEscape(sec)} {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	return s
}

func (c *ShoutrrrChannel) scrubErr(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(c.scrub(err.Error()))
}

// fail builds a scrubbed error for a transport/response problem.
func (c *ShoutrrrChannel) fail(format string, a ...any) error {
	msg := FailureReason(errors.New(c.scrub(fmt.Sprintf(format, a...))))
	return fmt.Errorf("%s: %s", c.name, c.scrub(msg))
}

// do performs req and returns the (bounded) response body and status. Any
// transport error is reduced to its cause: *url.Error embeds the full request
// URL, which for Telegram contains the bot token.
func (c *ShoutrrrChannel) do(req *http.Request) (int, string, error) {
	if c.reqHook != nil {
		c.reqHook(req)
	}
	if c.override != "" {
		ov, err := url.Parse(c.override)
		if err == nil {
			req.URL.Scheme, req.URL.Host = ov.Scheme, ov.Host
			req.Host = ""
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, "", c.fail("request failed: %v", err)
	}
	defer resp.Body.Close()
	// Scrub the whole read buffer first, then cut: a secret straddling the cut
	// would otherwise survive as an unrecognisable partial.
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	snippet := truncRunes(c.scrub(strings.TrimSpace(string(raw))), 256)
	return resp.StatusCode, snippet, nil
}

// expect2xx runs req and turns a non-2xx status into a scrubbed error.
func (c *ShoutrrrChannel) expect2xx(req *http.Request) error {
	code, snippet, err := c.do(req)
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return c.fail("server returned HTTP %d: %s", code, snippet)
	}
	return nil
}

var schemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,31}$`)

// parseShoutrrr builds one channel from a shoutrrr URL. index is the position
// in the configured list and only feeds the channel name.
func parseShoutrrr(index int, raw string, min types.RiskLevel, tmpl *shoutrrrTemplates) (*ShoutrrrChannel, error) {
	raw = strings.TrimSpace(raw)
	i := strings.Index(raw, "://")
	if i <= 0 {
		return nil, errors.New("not a shoutrrr URL (expected scheme://...)")
	}
	scheme := strings.ToLower(raw[:i])
	if !schemeRe.MatchString(scheme) {
		return nil, errors.New("not a shoutrrr URL (invalid scheme)")
	}
	base := scheme
	if j := strings.Index(scheme, "+"); j > 0 && scheme[:j] == "generic" {
		base = "generic"
	}
	u, err := url.Parse(raw)
	if err != nil {
		// net/url errors embed fragments of the input (a password containing
		// "/" ends up in the "invalid port" text), so no part of err is used.
		return nil, fmt.Errorf("%s: malformed URL (percent-encode special characters in the userinfo)", scheme)
	}
	var (
		ch   *ShoutrrrChannel
		perr error
	)
	switch base {
	case "ntfy":
		ch, perr = parseNtfy(u)
	case "discord":
		ch, perr = parseDiscord(u)
	case "slack":
		ch, perr = parseSlack(u)
	case "smtp":
		ch, perr = parseSMTPURL(u)
	case "gotify":
		ch, perr = parseGotify(u)
	case "pushover":
		ch, perr = parsePushover(u)
	case "telegram":
		ch, perr = parseTelegram(u)
	case "generic":
		ch, perr = parseGenericURL(u, scheme)
	default:
		return nil, fmt.Errorf("unsupported shoutrrr scheme %q", scheme)
	}
	if perr != nil {
		return nil, fmt.Errorf("%s: %w", base, perr)
	}
	ch.name = fmt.Sprintf("shoutrrr[%d]:%s", index, base)
	ch.service = base
	ch.min = min
	ch.tmpl = tmpl
	if ch.client == nil {
		ch.client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: noRedirect}
	}
	return ch, nil
}

// buildShoutrrr parses every configured URL. Errors never contain a URL.
func buildShoutrrr(sc config.ShoutrrrConfig) ([]*ShoutrrrChannel, error) {
	if !sc.Enabled {
		return nil, nil
	}
	var errs []error
	tmpl, err := newShoutrrrTemplates(sc.Templates.Title, sc.Templates.Body)
	if err != nil {
		errs = append(errs, fmt.Errorf("notifications.shoutrrr.templates: %w", err))
	}
	min := parseMin(sc.MinLevel)
	var out []*ShoutrrrChannel
	for i, raw := range sc.URLs {
		ch, err := parseShoutrrr(i, raw, min, tmpl)
		if err != nil {
			errs = append(errs, fmt.Errorf("notifications.shoutrrr.urls[%d]: %w", i, err))
			continue
		}
		out = append(out, ch)
	}
	if sc.Enabled && len(sc.URLs) == 0 {
		errs = append(errs, errors.New("notifications.shoutrrr.urls: enabled but no urls configured"))
	}
	return out, errors.Join(errs...)
}

// ValidateShoutrrr reports every problem with the shoutrrr config (bad URL,
// unknown scheme or param, unparsable template). Callers run it at startup so
// a typo is a hard error instead of a silently missing alert channel; it is
// separate from FromConfig, whose partial-success contract for the other
// channels is unchanged.
func ValidateShoutrrr(c *config.Config) error {
	if c == nil {
		return nil
	}
	_, err := buildShoutrrr(c.Notifications.Shoutrrr)
	return err
}

// ---- shared helpers -------------------------------------------------------

// noRedirect stops the client following redirects: a redirect target would
// receive the request body and custom headers (tokens).
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// truncRunes cuts s to at most n runes on a rune boundary.
func truncRunes(s string, n int) string { return truncUnits(s, n, false) }

func runeWidth(r rune, utf16w bool) int {
	if utf16w && r >= 0x10000 {
		return 2
	}
	return 1
}

// sizeOf measures s in runes, or UTF-16 code units when utf16w is set.
func sizeOf(s string, utf16w bool) int {
	if !utf16w {
		return utf8.RuneCountInString(s)
	}
	n := 0
	for _, r := range s {
		n += runeWidth(r, true)
	}
	return n
}

// truncUnits cuts s to at most n units (see sizeOf), ending in "…" when cut.
func truncUnits(s string, n int, utf16w bool) string {
	if n <= 0 || sizeOf(s, utf16w) <= n {
		return s
	}
	budget := n
	if n > 1 {
		budget = n - 1
	}
	w := 0
	var b strings.Builder
	for _, r := range s {
		rw := runeWidth(r, utf16w)
		if w+rw > budget {
			break
		}
		w += rw
		b.WriteRune(r)
	}
	if n > 1 {
		b.WriteString("…")
	}
	return b.String()
}

var paramNameRe = regexp.MustCompile(`^[a-z_]{1,32}$`)

// unsupportedParams are documented shoutrrr keys this implementation rejects
// on purpose; they are safe to name.
var unsupportedParams = map[string]bool{
	"title": true, "apiurl": true, "skiptlsverify": true, "usehtml": true,
	"useheader": true, "retry": true, "expire": true, "timestamp": true,
	"encryptionkey": true, "clienthost": true, "timeout": true, "json": true,
	"splitlines": true, "mentions": true, "thread_name": true,
}

// checkParams validates query parameters: every key must be in allowed. The
// offending key is echoed only when it is a known-unsupported shoutrrr key or
// within edit distance 2 of an allowed one; otherwise it could be secret text
// (a "&" inside a token, a bare "?secret"), so the error stays generic.
func checkParams(q url.Values, allowed ...string) error {
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for k := range q {
		lk := strings.ToLower(k)
		if ok[lk] {
			continue
		}
		if paramNameRe.MatchString(lk) {
			if unsupportedParams[lk] {
				return fmt.Errorf("parameter %q is not supported", lk)
			}
			for _, a := range allowed {
				if editDistance(lk, a) <= 2 {
					return fmt.Errorf("unknown parameter %q (did you mean %q?)", lk, a)
				}
			}
		}
		return errors.New("an unknown parameter is present")
	}
	return nil
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// lowerQuery returns q with lower-cased keys (shoutrrr params are case
// insensitive). Duplicate keys keep the first value.
func lowerQuery(q url.Values) url.Values {
	out := url.Values{}
	for k, v := range q {
		lk := strings.ToLower(k)
		if _, dup := out[lk]; !dup && len(v) > 0 {
			out[lk] = v
		}
	}
	return out
}

func parseYesNo(name, v string, def bool) (bool, error) {
	switch strings.ToLower(v) {
	case "":
		return def, nil
	case "yes", "true", "1", "on":
		return true, nil
	case "no", "false", "0", "off":
		return false, nil
	}
	return false, fmt.Errorf("parameter %q must be yes or no", name)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// schemeFor returns "http" when plain HTTP was explicitly requested.
func schemeFor(disableTLS bool) string {
	if disableTLS {
		return "http"
	}
	return "https"
}

// newReq builds a request; the URL (which may embed a token) is never echoed.
func (c *ShoutrrrChannel) newReq(ctx context.Context, method, target, contentType string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(string(body)))
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, c.fail("build request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

func joinErrs(errs []error) error { return errors.Join(errs...) }
