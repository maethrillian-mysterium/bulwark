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
		return fmt.Sprintf("registry: half of the request limit of %s is used or reserved; the rest is left for image pulls", e.Registry)
	}
	return fmt.Sprintf("registry: %s refused the request because its request limit is reached (429)", e.Registry)
}

// pullLimit is what is known of a registry's pull limit.
type pullLimit struct {
	limit, remaining int
	since            time.Time // when it was reported, or first assumed
	assumed          bool
}

// Docker Hub reports its limit in the ratelimit-limit and ratelimit-remaining
// headers of manifest responses that count. A pull-through cache in front of
// Docker Hub usually does not pass them on, so a registry that reports nothing
// is assumed to have Docker Hub's limit for an address without a login.
// Nothing is lost where there is none: a version is read only once, so the
// reads that did not fit follow in the next window.
const (
	assumedLimit  = 100
	assumedWindow = 6 * time.Hour
	// reportedStale is when a reported state stops being used. Every scan sends
	// HEAD requests just before its reads, so an older state means the registry
	// no longer reports a limit.
	reportedStale = time.Hour
	// pullsPerVersion is the most manifest GETs one version takes: the index
	// and one platform.
	pullsPerVersion = 2
)

func (l pullLimit) stale() bool {
	if l.assumed {
		return time.Since(l.since) > assumedWindow
	}
	return time.Since(l.since) > reportedStale
}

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
	c.limits[registry] = pullLimit{limit: limit, remaining: remaining, since: time.Now()}
}

// noteRefusal records a 429. Until the registry reports a new state, or an
// hour has passed, no optional read is sent to it.
func (c *Client) noteRefusal(registry string) {
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	if c.limits == nil {
		c.limits = map[string]pullLimit{}
	}
	limit := assumedLimit
	if old, seen := c.limits[registry]; seen {
		limit = old.limit
	}
	c.limits[registry] = pullLimit{limit: limit, since: time.Now()}
}

// VersionRead is a version label read from a registry, and when.
type VersionRead struct {
	Version string
	At      time.Time
}

// NoteEarlierReads tells the client about version reads that may have been
// made by another process, keyed by "<repository>@<digest>". They count
// against the assumed limit of a registry that reports none: without this,
// every run of a short-lived command would start with a full one.
func (c *Client) NoteEarlierReads(reads map[string]VersionRead) {
	type recent struct {
		n      int
		oldest time.Time
	}
	now := time.Now()
	byHost := map[string]recent{}
	for key, r := range reads {
		if age := now.Sub(r.At); age < 0 || age > assumedWindow {
			continue
		}
		host, _, _ := strings.Cut(key, "/")
		h := byHost[host]
		if h.n == 0 || r.At.Before(h.oldest) {
			h.oldest = r.At
		}
		h.n++
		byHost[host] = h
	}
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	for host, h := range byHost {
		left := max(assumedLimit-h.n*pullsPerVersion, 0)
		l, seen := c.limits[host]
		switch {
		case !seen || l.stale():
			l = pullLimit{limit: assumedLimit, remaining: left, since: h.oldest, assumed: true}
		case l.assumed:
			l.remaining = min(l.remaining, left)
		default:
			continue // the registry said what is left
		}
		if c.limits == nil {
			c.limits = map[string]pullLimit{}
		}
		c.limits[host] = l
	}
}

// reservePulls claims n counted requests for an optional read, or refuses when
// that would use more than half of the registry's limit.
func (c *Client) reservePulls(registry string, n int) error {
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	l, seen := c.limits[registry]
	if !seen || l.stale() {
		l = pullLimit{limit: assumedLimit, remaining: assumedLimit, since: time.Now(), assumed: true}
	}
	if l.remaining-n < (l.limit+1)/2 {
		return &RateLimitError{Registry: registry, Reserved: true}
	}
	l.remaining -= n
	if c.limits == nil {
		c.limits = map[string]pullLimit{}
	}
	c.limits[registry] = l
	return nil
}

// limitHeader parses "100;w=21600", the count before the window.
func limitHeader(h http.Header, name string) (int, bool) {
	v, _, _ := strings.Cut(h.Get(name), ";")
	n, err := strconv.Atoi(strings.TrimSpace(v))
	return n, err == nil && n >= 0
}
