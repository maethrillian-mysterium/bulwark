package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func limitHeaders(limit, remaining string) http.Header {
	h := http.Header{}
	h.Set("ratelimit-limit", limit)
	h.Set("ratelimit-remaining", remaining)
	return h
}

func TestReservePulls(t *testing.T) {
	const hub = "registry-1.docker.io"
	c := New()
	if err := c.reservePulls(hub, 2); err != nil {
		t.Fatalf("no limit reported: %v", err)
	}
	c.noteLimit(hub, http.MethodHead, limitHeaders("100;w=21600", "53;w=21600"))
	if err := c.reservePulls(hub, 2); err != nil {
		t.Fatalf("53 left: %v", err)
	}
	// An older answer to a GET must not undo the reservation.
	c.noteLimit(hub, http.MethodGet, limitHeaders("100;w=21600", "53;w=21600"))
	var limited *RateLimitError
	if err := c.reservePulls(hub, 2); !errors.As(err, &limited) || !limited.Reserved || limited.Registry != hub {
		t.Fatalf("51 left: err = %v, want a reserved RateLimitError", err)
	}
	if err := c.reservePulls("ghcr.io", 2); err != nil {
		t.Fatalf("another registry: %v", err)
	}
	// Unusable headers change nothing; a HEAD reports the new window.
	c.noteLimit(hub, http.MethodHead, limitHeaders("0", "100"))
	c.noteLimit(hub, http.MethodHead, limitHeaders("100", "many"))
	if c.reservePulls(hub, 2) == nil {
		t.Fatal("unusable headers reset the limit")
	}
	c.noteLimit(hub, http.MethodHead, limitHeaders("100;w=21600", "100;w=21600"))
	if err := c.reservePulls(hub, 2); err != nil {
		t.Fatalf("new window: %v", err)
	}
	c.noteLimit(hub, http.MethodHead, limitHeaders("100", "0"))
	l := c.limits[hub]
	l.at = time.Now().Add(-2 * limitStale)
	c.limits[hub] = l
	if err := c.reservePulls(hub, 2); err != nil {
		t.Fatalf("stale state: %v", err)
	}
}

func TestResolve_TooManyRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	_, err := newTestClient(srv).Resolve(context.Background(), demoRef)
	var limited *RateLimitError
	if !errors.As(err, &limited) || limited.Reserved || limited.Registry != demoRef.Registry {
		t.Fatalf("err = %v, want a RateLimitError", err)
	}
}
