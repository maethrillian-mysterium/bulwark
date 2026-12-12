package notifier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DeadmanTimeout bounds one dead-man ping. A slow monitor must never stall the
// next scan cycle.
const DeadmanTimeout = 10 * time.Second

// Deadman pings a healthchecks.io / Uptime Kuma push style URL after every
// scan cycle, so an external monitor raises the alarm when Bulwark stops
// completing cycles. The URL embeds a secret token: it is NEVER logged or
// returned in an error; only a redacted host is.
//
//   - cycle completed without error: GET URL
//   - cycle returned an error: GET FailURL when set, otherwise nothing (the
//     absence of the success ping is the alarm)
//
// A failed ping is a WARN, never an error that reaches the scan loop.
type Deadman struct {
	url     string
	failURL string
	client  *http.Client
	logger  *slog.Logger
}

// ValidateDeadmanURL checks that raw is an absolute http(s) URL with a host.
// The returned error never contains raw.
func ValidateDeadmanURL(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("must be a non-empty URL without whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("must use the http or https scheme (is a ${VAR} unset?)")
	}
	if u.Hostname() == "" {
		return errors.New("has no host")
	}
	return nil
}

// NewDeadman builds a Deadman. failURL may be empty. Errors never include the
// URLs. A nil logger uses slog.Default.
func NewDeadman(pingURL, failURL string, logger *slog.Logger) (*Deadman, error) {
	if err := ValidateDeadmanURL(pingURL); err != nil {
		return nil, fmt.Errorf("deadman url: %w", err)
	}
	if failURL != "" {
		if err := ValidateDeadmanURL(failURL); err != nil {
			return nil, fmt.Errorf("deadman fail_url: %w", err)
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	// The token is part of the URL: over http:// it travels in cleartext.
	// Warn (host only, never the URL) rather than refuse: a LAN monitor on
	// plain http is a legitimate homelab choice.
	for kind, raw := range map[string]string{"url": pingURL, "fail_url": failURL} {
		if strings.HasPrefix(strings.ToLower(raw), "http://") {
			logger.Warn("deadman: "+kind+" uses cleartext http://; the secret token in it travels unencrypted (use https)", "host", redactedHost(raw))
		}
	}
	return &Deadman{
		url:     pingURL,
		failURL: failURL,
		logger:  logger,
		client: &http.Client{
			Timeout: DeadmanTimeout,
			// A redirect could hand the secret URL's request to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Ping reports a finished cycle. cycleErr is the cycle's result. A cancelled
// cycle (daemon shutdown) sends nothing. Safe on a nil receiver.
func (d *Deadman) Ping(ctx context.Context, cycleErr error) {
	if d == nil {
		return
	}
	target, kind := d.url, "success"
	if cycleErr != nil {
		if errors.Is(cycleErr, context.Canceled) {
			return
		}
		if d.failURL == "" {
			d.logger.Debug("deadman: cycle failed; no fail_url configured, sending nothing")
			return
		}
		target, kind = d.failURL, "failure"
	}
	// The ping must still go out if the cycle ran out its own deadline, so it
	// gets a fresh bounded context, but a daemon shutdown (ctx cancelled) skips it.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DeadmanTimeout)
	defer cancel()
	if err := d.get(pctx, target); err != nil {
		d.logger.Warn("deadman: ping failed", "kind", kind, "host", redactedHost(target), "err", err)
		return
	}
	d.logger.Debug("deadman: ping sent", "kind", kind, "host", redactedHost(target))
}

func (d *Deadman) get(ctx context.Context, target string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return errors.New("could not build request")
	}
	req.Header.Set("User-Agent", "bulwark-deadman")
	resp, err := d.client.Do(req)
	if err != nil {
		return scrubURLError(err, target)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

// scrubURLError removes the request URL (net/http embeds it in *url.Error) and
// any fragment of it from err's text.
func scrubURLError(err error, target string) error {
	var ue *url.Error
	msg := err.Error()
	if errors.As(err, &ue) && ue.Err != nil {
		msg = ue.Err.Error()
	}
	if u, perr := url.Parse(target); perr == nil {
		for _, secret := range []string{target, u.EscapedPath(), u.Path, u.RawQuery, u.Fragment, u.User.String()} {
			if len(secret) >= 3 && secret != "/" {
				msg = strings.ReplaceAll(msg, secret, "<redacted>")
			}
		}
	}
	return errors.New(FailureReason(errors.New(msg)))
}

// redactedHost returns only the host name of raw (no port, path, query or
// userinfo), or "unknown" when it cannot be parsed.
func redactedHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "unknown"
	}
	if h, _, serr := net.SplitHostPort(u.Host); serr == nil && h != "" {
		return h
	}
	return u.Hostname()
}
