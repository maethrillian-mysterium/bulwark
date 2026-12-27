package registry

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RateLimitError means the registry's request limit stands in the way: it
// refused a request (429), or an optional read was not sent because it would
// have used the half of the limit that is left for real pulls.
type RateLimitError struct {
	Registry string
	Reserved bool // not sent, to keep the rest of the limit free
}

func (e *RateLimitError) Error() string {
	if e.Reserved {
		return fmt.Sprintf("registry: half of the request limit of %s is used; the rest is left for image pulls", e.Registry)
	}
	return fmt.Sprintf("registry: %s refused the request because its request limit is reached (429)", e.Registry)
}

// pullLimit is the last state a registry reported in its ratelimit-limit and
// ratelimit-remaining headers. Docker Hub sends them on manifest requests that
// count, and leaves them out where no limit applies.
type pullLimit struct {
	limit, remaining int
	at               time.Time
}

// limitStale is when a reported state stops being used. Every scan sends HEAD
// requests just before its reads, so an older state means the registry no
// longer reports a limit.
const limitStale = time.Hour

// noteLimit records the limit headers of a manifest response. Docker Hub
// counts a GET and not a HEAD. The answer to a GET can be older than a
// reservation made since, so a GET never raises the number left.
func (c *Client) noteLimit(registry, method string, h http.Header) {
	limit, ok := limitHeader(h, "ratelimit-limit")
	remaining, ok2 := limitHeader(h, "ratelimit-remaining")
	if !ok || !ok2 || limit <= 0 {
		return
	}
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	if old, seen := c.limits[registry]; seen && method == http.MethodGet {
		remaining = min(remaining, old.remaining)
	}
	if c.limits == nil {
		c.limits = map[string]pullLimit{}
	}
	c.limits[registry] = pullLimit{limit: limit, remaining: remaining, at: time.Now()}
}

// reservePulls claims n counted requests for an optional read, or refuses when
// that would use more than half of the registry's limit.
func (c *Client) reservePulls(registry string, n int) error {
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	l, seen := c.limits[registry]
	if !seen || time.Since(l.at) > limitStale {
		return nil // no limit reported
	}
	if l.remaining-n < (l.limit+1)/2 {
		return &RateLimitError{Registry: registry, Reserved: true}
	}
	l.remaining -= n
	c.limits[registry] = l
	return nil
}

// limitHeader parses "100;w=21600", the count before the window.
func limitHeader(h http.Header, name string) (int, bool) {
	v, _, _ := strings.Cut(h.Get(name), ";")
	n, err := strconv.Atoi(strings.TrimSpace(v))
	return n, err == nil && n >= 0
}
