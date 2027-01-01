package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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
	l.since = time.Now().Add(-2 * reportedStale)
	c.limits[hub] = l
	if err := c.reservePulls(hub, 2); err != nil {
		t.Fatalf("stale state: %v", err)
	}
}

// A registry that reports no limit may be a cache in front of Docker Hub.
func TestReservePulls_NoLimitReported(t *testing.T) {
	const mirror = "mirror.example.com"
	c := New()
	for i := 0; i < 25; i++ {
		if err := c.reservePulls(mirror, 2); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	if c.reservePulls(mirror, 2) == nil {
		t.Fatal("more than half of the assumed limit was used")
	}
	l := c.limits[mirror]
	l.since = time.Now().Add(-assumedWindow + time.Minute)
	c.limits[mirror] = l
	if c.reservePulls(mirror, 2) == nil {
		t.Fatal("the assumed window ended early")
	}
	l.since = time.Now().Add(-assumedWindow - time.Minute)
	c.limits[mirror] = l
	if err := c.reservePulls(mirror, 2); err != nil {
		t.Fatalf("next window: %v", err)
	}
}

func TestImageVersion_ReadOncePerRepositoryAndDigest(t *testing.T) {
	cfg := configJSON("16.4")
	man := manifestJSON(cfg)
	gets := 0
	inner := blobServer(t, []string{cfg, man}, nil)
	defer inner.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets++
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := newTestClient(srv)
	other := demoRef
	other.Repository = "library/other"
	for i, tc := range []struct {
		ref  Reference
		want int
	}{{demoRef, 2}, {demoRef, 2}, {other, 4}} {
		if v, err := c.ImageVersion(context.Background(), tc.ref, digestOf(man)); err != nil || v != "16.4" || gets != tc.want {
			t.Fatalf("call %d: %q, %v, %d requests; want 16.4 and %d", i, v, err, gets, tc.want)
		}
	}
}

// A token endpoint that refuses is the same refusal.
func TestResolve_TokenTooManyRequests(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c := newTestClient(srv)
	c.plainHTTP = map[string]bool{strings.TrimPrefix(srv.URL, "http://"): true}
	_, err := c.Resolve(context.Background(), demoRef)
	var limited *RateLimitError
	if !errors.As(err, &limited) {
		t.Fatalf("err = %v, want a RateLimitError", err)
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

// One refusal ends the optional reads, until the registry reports a new state.
func TestImageVersion_NotSentAfterRefusal(t *testing.T) {
	gets, refuse := 0, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
		}
		if refuse {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("ratelimit-limit", "100;w=21600")
		w.Header().Set("ratelimit-remaining", "100;w=21600")
		w.Header().Set("Docker-Content-Digest", digestOf("x"))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	ctx := context.Background()
	if _, err := c.Resolve(ctx, demoRef); err == nil {
		t.Fatal("want a refusal")
	}
	if _, err := c.ImageVersion(ctx, demoRef, digestOf("x")); err == nil || gets != 0 {
		t.Fatalf("after a refused check: err = %v, %d reads sent", err, gets)
	}
	refuse = false
	if _, err := c.Resolve(ctx, demoRef); err != nil {
		t.Fatal(err)
	}
	if _, _ = c.ImageVersion(ctx, demoRef, digestOf("x")); gets != 1 {
		t.Fatalf("after a new state: %d reads sent, want 1", gets)
	}
}

func TestNoteEarlierReads(t *testing.T) {
	now := time.Now()
	reads := map[string]VersionRead{}
	add := func(host string, n int, at time.Time) {
		for i := 0; i < n; i++ {
			reads[host+"/app"+strconv.Itoa(i)+"@sha256:"+at.String()] = VersionRead{At: at}
		}
	}
	add("full.example.com", 25, now.Add(-time.Hour))
	add("old.example.com", 25, now.Add(-assumedWindow-time.Hour))
	add("reported.example.com", 25, now.Add(-time.Hour))
	add("many.example.com", 80, now.Add(-time.Hour))
	c := New()
	c.noteLimit("reported.example.com", http.MethodHead, limitHeaders("100", "100"))
	c.NoteEarlierReads(reads)
	for host, allowed := range map[string]bool{
		"full.example.com": false, "many.example.com": false,
		"old.example.com": true, "reported.example.com": true, "other.example.com": true,
	} {
		if err := c.reservePulls(host, 2); (err == nil) != allowed {
			t.Errorf("%s: err = %v, want allowed = %v", host, err, allowed)
		}
	}
	// Told again within the window, it neither adds up nor resets.
	c = New()
	reads = map[string]VersionRead{}
	add("half.example.com", 10, now.Add(-time.Hour))
	for i := 0; i < 15; i++ {
		c.NoteEarlierReads(reads)
		if err := c.reservePulls("half.example.com", 2); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	c.NoteEarlierReads(reads)
	if c.reservePulls("half.example.com", 2) == nil {
		t.Error("more than half used")
	}
}

// Storage answers a blob request through a signed URL. It must not reach an
// error text: those are sent in alerts.
func TestErrorsHideSignedURLs(t *testing.T) {
	for name, location := range map[string]string{
		"unreachable": "http://user:SECRET@127.0.0.1:1/blob?verify=SECRET#SECRET",
		"malformed":   "http://bad host/blob?verify=SECRET",
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			defer srv.Close()
			_, err := newTestClient(srv).getVerified(context.Background(), demoRef, "blobs", digestOf("x"), 10)
			if err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("err = %v", err)
			}
		})
	}
}
