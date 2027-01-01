package notifier

// Native implementation of the shoutrrr notification URL format (no shoutrrr
// dependency). Docs used as the source of truth (maintained fork):
// https://shoutrrr.nickfedor.com/v0.26.0/services/ (one page per service,
// cited above each parser below).
//
// Strictness: an unknown scheme is an error naming only the scheme; an unknown
// query parameter is named only when it is a known-unsupported shoutrrr key
// (anything else could be secret text, e.g. a bare "?secret"). No error ever contains the URL, userinfo or a token.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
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
	// basicAuth lists "user:pass" pairs whose base64 form is scrubbed too.
	basicAuth []string
	mailSend  func(from string, to []string, msg []byte) error
	now       func() time.Time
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
	// Rendered text is not scrubbed: templates see only event fields (no
	// channel secrets), and --render must equal what Notify sends.
	title, body, err = c.tmpl.render(e, c.limits)
	return title, body, c.scrubErr(err)
}

// Notify sends the batch, failure-class events first so alarms are never
// queued behind routine notices (see planMessages for the order and for how
// many waiting updates are listed in one message). A grouped message uses the
// built-in text: a user template describes a single event. A template failure
// never drops an event: the default text is sent and the problem is logged.
// ctx is checked before every send; what was not sent is in the DeliveryError.
func (c *ShoutrrrChannel) Notify(ctx context.Context, events []Event) error {
	var failed deliveryErrors
	groupBody := c.limits.Body
	if strings.HasPrefix(c.service, "generic") {
		groupBody = 0 // read by programs, which expect one event per request
	}
	plan := planMessages(events, groupBody)
	for i, p := range plan {
		if cerr := ctx.Err(); cerr != nil {
			var rest []int
			for _, q := range plan[i:] {
				rest = append(rest, q.Events...)
			}
			failed.add(rest, fmt.Errorf("%s: %d events not sent: %w", c.name, len(rest), cerr))
			break
		}
		m := shoutrrrOut{Title: p.Title, Body: p.Body, Event: p.Event, Urgent: p.Event.IsFailure()}
		if p.grouped() {
			m.Title = truncUnits(m.Title, c.limits.Title, c.limits.UTF16)
		} else {
			var rerr error
			m.Title, m.Body, rerr = c.tmpl.render(p.Event, c.limits)
			if rerr != nil {
				slog.Warn("shoutrrr template failed; sent default text", "channel", c.name, "err", c.scrubErr(rerr))
			}
		}
		if err := c.send(ctx, c, m); err != nil {
			failed.add(p.Events, err)
		}
	}
	return failed.err()
}

// lowerPercent lower-cases the hex digits of every %XX escape in s.
var pctRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func lowerPercent(s string) string {
	return pctRe.ReplaceAllStringFunc(s, strings.ToLower)
}

// scrubVariants returns every secret form to mask, longest first so a secret
// that contains another is replaced whole. Forms: raw, query/path escaped (and
// their lower-case percent variants), JSON-escaped, and base64 of every
// basic-auth "user:pass" pair (the Authorization header value).
func (c *ShoutrrrChannel) scrubVariants() []string {
	seen := map[string]bool{}
	var vs []string
	add := func(v string) {
		if len(v) >= 3 && !seen[v] {
			seen[v] = true
			vs = append(vs, v)
		}
	}
	for _, sec := range c.secrets {
		if len(sec) < 3 {
			continue
		}
		add(sec)
		for _, v := range []string{url.QueryEscape(sec), url.PathEscape(sec)} {
			add(v)
			add(lowerPercent(v))
		}
		if b, err := json.Marshal(sec); err == nil && len(b) >= 2 {
			add(string(b[1 : len(b)-1]))
		}
	}
	for _, pair := range c.basicAuth {
		raw := []byte(pair)
		add(base64.StdEncoding.EncodeToString(raw))
		add(base64.RawStdEncoding.EncodeToString(raw))
		add(base64.URLEncoding.EncodeToString(raw))
		add(base64.RawURLEncoding.EncodeToString(raw))
	}
	sort.SliceStable(vs, func(i, j int) bool { return len(vs[i]) > len(vs[j]) })
	return vs
}

// scrub removes every known secret (and its URL-escaped forms) from s.
func (c *ShoutrrrChannel) scrub(s string) string {
	for _, v := range c.scrubVariants() {
		s = strings.ReplaceAll(s, v, "***")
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

// maxScrubbedBody bounds the full response body read for APIs whose success
// is in the body (Slack chat.postMessage).
const maxScrubbedBody = 1 << 20

// readScrubbed reads up to limit bytes of resp plus the longest secret form,
// scrubs the whole buffer, cuts it to limit, then masks any trailing text that
// is the start of a secret form. Replacements shorten the buffer, so the start
// of a secret straddling the read end can be pulled inside limit; the final
// trailing-prefix pass removes it.
func (c *ShoutrrrChannel) readScrubbed(resp *http.Response, limit int) string {
	longest := 0
	for _, v := range c.scrubVariants() {
		longest = max(longest, len(v))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, int64(limit+longest)))
	s := c.scrub(strings.TrimSpace(string(raw)))
	if len(s) > limit {
		s = s[:limit]
	}
	return maskSecretPrefixTail(s, c.scrubVariants())
}

// maskSecretPrefixTail replaces a suffix of s that is a proper prefix of any
// variant (at least 3 bytes) with "***".
func maskSecretPrefixTail(s string, variants []string) string {
	cut := len(s)
	for _, v := range variants {
		for k := min(len(v)-1, len(s)); k >= 3; k-- {
			if strings.HasSuffix(s, v[:k]) {
				cut = min(cut, len(s)-k)
				break
			}
		}
	}
	if cut == len(s) {
		return s
	}
	return s[:cut] + "***"
}

// do performs req and returns the (bounded) response snippet and status.
func (c *ShoutrrrChannel) do(req *http.Request) (int, string, error) {
	code, full, err := c.doBody(req, 4*256)
	if err != nil {
		return 0, "", err
	}
	return code, truncRunes(full, 256), nil
}

// doBody performs req and returns the status and the scrubbed body (at most
// limit bytes). Any transport error is reduced to its cause: *url.Error
// embeds the full request URL, which for Telegram contains the bot token.
func (c *ShoutrrrChannel) doBody(req *http.Request, limit int) (int, string, error) {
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
	return resp.StatusCode, c.readScrubbed(resp, limit), nil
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
	// A raw '#' starts a URL fragment and silently truncates whatever
	// credential precedes it, so it must be percent-encoded.
	if strings.Contains(raw, "#") {
		return nil, fmt.Errorf("%s: '#' must be percent-encoded as %%23", scheme)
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
	if u.Fragment != "" || u.RawFragment != "" {
		return nil, fmt.Errorf("%s: '#' must be percent-encoded as %%23", scheme)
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
	// A decoded credential with a control byte (e.g. %0A) can never be sent:
	// it breaks the header or request line on every post, alarms included.
	for _, sec := range append(append([]string{}, ch.secrets...), ch.basicAuth...) {
		if strings.IndexFunc(sec, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, fmt.Errorf("%s: a credential contains a control character (check its percent-encoding)", base)
		}
	}
	ch.name = fmt.Sprintf("shoutrrr[%d]:%s", index, base)
	ch.service = base
	ch.min = min
	ch.tmpl = tmpl.clone() // own breaker per channel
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
	if sc.MinLevel != "" && types.ParseRiskLevel(sc.MinLevel) == types.RiskUnknown {
		errs = append(errs, errors.New("notifications.shoutrrr.min_level: must be safe, review or breaking"))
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

// unsupportedParams are documented shoutrrr keys this implementation rejects
// on purpose; they are safe to name.
var unsupportedParams = map[string]bool{
	"title": true, "apiurl": true, "skiptlsverify": true, "usehtml": true,
	"useheader": true, "retry": true, "expire": true, "timestamp": true,
	"encryptionkey": true, "clienthost": true, "timeout": true, "json": true,
	"splitlines": true, "mentions": true, "thread_name": true,
	// Documented shoutrrr keys of the 8 services that are rejected here.
	"usestarttls": true, "requirestarttls": true, "level": true,
	"auth": true, "encryption": true, "fromaddress": true, "toaddresses": true,
	"subject": true, "host": true, "port": true, "password": true, "username": true,
	"color": true, "colorerror": true, "colordebug": true, "colorinfo": true, "colorwarn": true,
	"avatar": true, "avatarurl": true, "threadid": true, "thread_id": true,
	"actions": true, "attach": true, "cache": true, "delay": true, "email": true,
	"firebase": true, "filename": true, "url": true, "urltitle": true, "sound": true,
	"ttl": true, "html": true, "devices": true, "priority": true, "tags": true,
	"notification": true, "parsemode": true, "preview": true, "chats": true,
	"channels": true, "botname": true, "icon": true, "token": true, "scheme": true,
	"disabletls": true, "click": true, "markdown": true, "method": true,
	"contenttype": true, "template": true, "titlekey": true, "messagekey": true,
	"from": true, "to": true, "fromname": true,
}

// knownParams are names safe to echo in a duplicate-key error: every
// documented shoutrrr parameter (supported or not) of these services.
var knownParams = unsupportedParams

// checkParams validates query parameters: every key must be in allowed. The
// offending key is named only when it is a documented shoutrrr key this
// implementation rejects; anything else could be secret text (a "&" inside a
// token, a bare "?secret"), so the error lists the supported parameters and
// never echoes the key.
func checkParams(q url.Values, allowed ...string) error {
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lk := strings.ToLower(k)
		if ok[lk] {
			continue
		}
		if knownParams[lk] {
			return fmt.Errorf("parameter %q is not supported", lk)
		}
		sup := append([]string(nil), allowed...)
		sort.Strings(sup)
		return fmt.Errorf("an unknown parameter is present (supported: %s)", strings.Join(sup, ", "))
	}
	return nil
}

// queryParams parses u's query with url.ParseQuery (u.Query() silently drops
// pairs containing ';', which would turn a credential like token=a;b into an
// empty one) and lower-cases the keys. The error never echoes the value.
func queryParams(u *url.URL) (url.Values, error) {
	raw, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errMalformedQuery
	}
	return lowerQuery(raw)
}

var errMalformedQuery = errors.New("malformed query string (percent-encode ';' and '&' in values)")

// lowerQuery returns q with lower-cased keys (shoutrrr params are case
// insensitive). A key given twice, also by case ("?Priority=1&priority=9"),
// is an error; it is named only when it is a known parameter name.
func lowerQuery(q url.Values) (url.Values, error) {
	out := url.Values{}
	for k, v := range q {
		lk := strings.ToLower(k)
		if _, dup := out[lk]; dup || len(v) > 1 {
			if knownParams[lk] {
				return nil, fmt.Errorf("parameter %q is a duplicate", lk)
			}
			return nil, errors.New("a duplicate parameter is present")
		}
		if len(v) > 0 {
			out[lk] = v
		}
	}
	return out, nil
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
