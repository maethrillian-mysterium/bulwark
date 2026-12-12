package notifier

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const testPingToken = "tok" + "en-0123456789abcdef"

func bufLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestDeadmanSuccessPingHitsURL(t *testing.T) {
	var okHits, failHits int32
	var gotMethod string
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		atomic.AddInt32(&okHits, 1)
	}))
	defer ok.Close()
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&failHits, 1) }))
	defer fail.Close()
	d, err := NewDeadman(ok.URL+"/ping/"+testPingToken, fail.URL+"/fail/"+testPingToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Ping(context.Background(), nil)
	if okHits != 1 || failHits != 0 || gotMethod != http.MethodGet {
		t.Fatalf("ok=%d fail=%d method=%s", okHits, failHits, gotMethod)
	}
}

func TestDeadmanFailPingOnCycleError(t *testing.T) {
	var okHits, failHits int32
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&okHits, 1) }))
	defer ok.Close()
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&failHits, 1) }))
	defer fail.Close()
	d, _ := NewDeadman(ok.URL+"/p", fail.URL+"/f", nil)
	d.Ping(context.Background(), errors.New("scan broke"))
	if okHits != 0 || failHits != 1 {
		t.Fatalf("ok=%d fail=%d", okHits, failHits)
	}
}

func TestDeadmanNoFailURLSendsNothing(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	d, _ := NewDeadman(srv.URL+"/p", "", nil)
	d.Ping(context.Background(), errors.New("scan broke"))
	if hits != 0 {
		t.Fatalf("hits=%d, want 0 (absence of success ping is the alarm)", hits)
	}
}

func TestDeadmanCancelledCycleSendsNothing(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	d, _ := NewDeadman(srv.URL+"/p", srv.URL+"/f", nil)
	d.Ping(context.Background(), context.Canceled)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.Ping(ctx, nil)
	if hits != 0 {
		t.Fatalf("hits=%d, want 0 on shutdown", hits)
	}
	var nilD *Deadman
	nilD.Ping(context.Background(), nil) // must not panic
}

func TestDeadmanFailureNeverLeaksURL(t *testing.T) {
	// Server returns 500: status error path.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	var buf bytes.Buffer
	d, _ := NewDeadman(srv.URL+"/ping/"+testPingToken+"?k="+testPingToken, "", bufLogger(&buf))
	d.Ping(context.Background(), nil)
	if !strings.Contains(buf.String(), "deadman: ping failed") {
		t.Fatalf("expected WARN, got %q", buf.String())
	}
	srv.Close()
	// Closed server: transport error path (net/http embeds the URL in the error).
	buf.Reset()
	d.Ping(context.Background(), nil)
	out := buf.String()
	if !strings.Contains(out, "deadman: ping failed") || !strings.Contains(out, "level=WARN") {
		t.Fatalf("expected WARN, got %q", out)
	}
	if strings.Contains(out, testPingToken) || strings.Contains(out, "/ping/") || strings.Contains(out, "http://") {
		t.Fatalf("log leaks the URL: %q", out)
	}
}

func TestDeadmanDoesNotFollowRedirects(t *testing.T) {
	var hits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	var buf bytes.Buffer
	d, _ := NewDeadman(redir.URL+"/p", "", bufLogger(&buf))
	d.Ping(context.Background(), nil)
	if hits != 0 {
		t.Fatal("redirect was followed")
	}
	if !strings.Contains(buf.String(), "unexpected HTTP status 302") {
		t.Fatalf("log = %q", buf.String())
	}
}

func TestNewDeadmanValidation(t *testing.T) {
	secret := "https://hc.example.com/ping/" + testPingToken
	for _, tc := range []struct{ url, fail string }{
		{"", ""},
		{"ftp://hc.example.com/x", ""},
		{"hc.example.com/x", ""},
		{"${HC_" + "URL}", ""},
		{"https://", ""},
		{"https://hc.example.com/ with space", ""},
		{secret, "gopher://hc.example.com/x"},
	} {
		_, err := NewDeadman(tc.url, tc.fail, nil)
		if err == nil {
			t.Errorf("NewDeadman(%q,%q) must fail", tc.url, tc.fail)
			continue
		}
		if strings.Contains(err.Error(), testPingToken) || strings.Contains(err.Error(), tc.url) && tc.url != "" {
			t.Errorf("error leaks URL: %v", err)
		}
	}
	if _, err := NewDeadman(secret, "https://hc.example.com/fail", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRedactedHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://hc.example.com/ping/abc":           "hc.example.com",
		"http://user:pw@192.0.2.10:8080/push/abc?x": "192.0.2.10",
		"::bad":     "unknown",
		"/relative": "unknown",
	} {
		if got := redactedHost(in); got != want {
			t.Errorf("redactedHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// Review L7: an http:// dead-man URL carries its token in cleartext: WARN
// (host only, never the URL or token); https is silent.
func TestDeadmanWarnsOnCleartextHTTP(t *testing.T) {
	var buf bytes.Buffer
	if _, err := NewDeadman("http://monitor.example.com/ping/"+testPingToken, "https://monitor.example.com/fail/"+testPingToken, bufLogger(&buf)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "cleartext") || !strings.Contains(out, "monitor.example.com") {
		t.Fatalf("expected a WARN naming the host, got %q", out)
	}
	if strings.Contains(out, testPingToken) || strings.Contains(out, "/ping/") || strings.Count(out, "cleartext") != 1 {
		t.Fatalf("must not log the URL/token, and warn only for the http one: %q", out)
	}
	buf.Reset()
	if _, err := NewDeadman("https://monitor.example.com/ping/"+testPingToken, "", bufLogger(&buf)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "WARN") {
		t.Fatalf("https must not warn: %q", buf.String())
	}
}
