package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// U07 fake-daemon tests: each call carries its own deadline instead of the
// old blanket 30s HTTP timeout.

// hold blocks a fake-daemon handler for d, or until the client gives up.
// The body is drained first: the server notices a client hang-up (and
// cancels r.Context) only once it is reading the connection again.
func hold(r *http.Request, d time.Duration) {
	_, _ = io.Copy(io.Discard, r.Body)
	select {
	case <-r.Context().Done():
	case <-time.After(d):
	}
}

// shortTimeouts makes the read and write deadlines tiny, so a call that is
// wrongly bounded by them fails fast.
func shortTimeouts(c *Client) {
	c.ReadTimeout = 50 * time.Millisecond
	c.WriteTimeout = 50 * time.Millisecond
}

func TestNew_NoBlanketHTTPTimeout(t *testing.T) {
	for _, host := range []string{"", "tcp://socket-proxy:2375", "http://127.0.0.1:2375"} {
		if got := New(host).HTTPClient.Timeout; got != 0 {
			t.Errorf("New(%q).HTTPClient.Timeout = %s, want 0 (per-call deadlines)", host, got)
		}
	}
}

// scaleGrace makes one second of stop grace 10ms, so a test can tell a
// 90s grace (900ms) from the engine's 10s default (100ms) in real time.
func scaleGrace(t *testing.T, c *Client) {
	t.Helper()
	old := stopGraceUnit
	stopGraceUnit = 10 * time.Millisecond
	t.Cleanup(func() { stopGraceUnit = old })
	c.StopMargin = 50 * time.Millisecond
	// Only writes are shortened: the inspect inside the stop keeps the
	// default read timeout, so a slow runner cannot push it onto the
	// unscaled MaxStopGrace fallback.
	c.WriteTimeout = 50 * time.Millisecond
}

func TestStop_LongGracePeriodOutlivesShortTimeouts(t *testing.T) {
	// The daemon answers a stop only after the grace period. A stop with
	// t=90 (900ms scaled) must not be bounded by the write timeout or by
	// the engine default grace (100ms scaled).
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("t") != "90" {
			t.Errorf("stop t = %q, want 90", r.URL.Query().Get("t"))
		}
		hold(r, 400*time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	scaleGrace(t, c)
	if err := c.StopContainer(context.Background(), "db", 90); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
}

func stopFake(t *testing.T, config string, stopHold time.Duration, stopQuery *string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
			fmt.Fprintf(w, `{"Id":"db","Name":"/db","Config":%s}`, config)
		case strings.HasSuffix(r.URL.Path, "/stop"):
			*stopQuery = r.URL.RawQuery
			hold(r, stopHold)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})
}

func TestStop_ContainerStopTimeoutUsedWhenNoneGiven(t *testing.T) {
	// No t passed: the engine waits the container's own StopTimeout
	// (compose stop_grace_period: 90s), so the client must too.
	var stopQuery string
	c, srv := newTestClient(stopFake(t, `{"Image":"postgres:16","StopTimeout":90}`, 400*time.Millisecond, &stopQuery))
	defer srv.Close()
	scaleGrace(t, c)
	if err := c.StopContainer(context.Background(), "db", 0); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	if stopQuery != "" {
		t.Errorf("stop query = %q, want none (engine picks the container's own grace)", stopQuery)
	}
}

func TestStop_EngineDefaultGraceStillBounded(t *testing.T) {
	// Control for the test above: with no StopTimeout the engine default
	// (100ms scaled) + margin applies, so the same slow stop times out.
	var stopQuery string
	c, srv := newTestClient(stopFake(t, `{"Image":"postgres:16"}`, 2*time.Second, &stopQuery))
	defer srv.Close()
	scaleGrace(t, c)
	if err := c.StopContainer(context.Background(), "db", 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestStopDeadline(t *testing.T) {
	cases := []struct {
		name    string
		timeout int
		inspect string // "" = inspect fails
		want    time.Duration
	}{
		{"explicit t overrides container", 90, `{"Config":{"StopTimeout":5}}`, 120 * time.Second},
		{"container StopTimeout", 0, `{"Config":{"StopTimeout":90}}`, 120 * time.Second},
		{"engine default", 0, `{"Config":{"Image":"x"}}`, 40 * time.Second},
		{"wait forever is bounded", 0, `{"Config":{"StopTimeout":-1}}`, MaxStopGrace + DefaultStopMargin},
		{"inspect fails", 0, "", MaxStopGrace + DefaultStopMargin},
		{"huge t is clamped", 1 << 62, "", MaxStopGrace + DefaultStopMargin},
		{"huge StopTimeout is clamped", 0, `{"Config":{"StopTimeout":9223372036854775807}}`, MaxStopGrace + DefaultStopMargin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.inspect == "" {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				fmt.Fprint(w, tc.inspect)
			}))
			defer srv.Close()
			if got := c.stopDeadline(context.Background(), "c", tc.timeout); got != tc.want {
				t.Errorf("stopDeadline = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestStop_CallerDeadlineStillWins(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hold(r, 5*time.Second)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := c.StopContainer(ctx, "db", 90)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("stop ran %s past the caller's 100ms deadline", time.Since(start))
	}
}

func TestInspect_TimesOutQuickly(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hold(r, 5*time.Second)
	}))
	defer srv.Close()
	c.ReadTimeout = 100 * time.Millisecond
	start := time.Now()
	_, err := c.InspectContainer(context.Background(), "app")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if !strings.Contains(err.Error(), "GET /containers/app/json: timed out") {
		t.Errorf("error does not name the call: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("inspect took %s, want about 100ms", time.Since(start))
	}
}

func TestReadsAndWrites_BoundedByTheirTimeouts(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hold(r, 5*time.Second)
	}))
	defer srv.Close()
	shortTimeouts(c)
	ctx := context.Background()
	calls := map[string]func() error{
		"ping":          func() error { return c.Ping(ctx) },
		"list":          func() error { _, err := c.ListContainers(ctx, true); return err },
		"inspect image": func() error { _, err := c.InspectImage(ctx, "x"); return err },
		"start":         func() error { return c.StartContainer(ctx, "x") },
		"remove":        func() error { return c.RemoveContainer(ctx, "x", true) },
		"rename":        func() error { return c.RenameContainer(ctx, "x", "y") },
		"create": func() error {
			_, err := c.CreateContainer(ctx, "x", CreateContainerConfig{Config: []byte(`{}`)})
			return err
		},
		"inspect contnr": func() error { _, err := c.InspectContainer(ctx, "x"); return err },
	}
	for name, call := range calls {
		start := time.Now()
		if err := call(); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: err = %v, want deadline exceeded", name, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
}

func TestPull_StalledStreamFailsAfterIdleTimeout(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `{"status":"Pulling from library/postgres"}`)
		w.(http.Flusher).Flush()
		hold(r, 5*time.Second) // registry stalls mid-pull
	}))
	defer srv.Close()
	c.PullIdleTimeout = 150 * time.Millisecond
	start := time.Now()
	err := c.PullImage(context.Background(), "postgres:16")
	if !errors.Is(err, ErrPullStalled) {
		t.Fatalf("err = %v, want ErrPullStalled", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("stalled pull took %s to fail, want about 150ms", d)
	}
}

func TestPull_NoResponseHeadersFailsAfterIdleTimeout(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hold(r, 5*time.Second)
	}))
	defer srv.Close()
	c.PullIdleTimeout = 150 * time.Millisecond
	if err := c.PullImage(context.Background(), "postgres:16"); !errors.Is(err, ErrPullStalled) {
		t.Fatalf("err = %v, want ErrPullStalled", err)
	}
}

func TestPull_SlowButSteadyPullOutlivesIdleTimeout(t *testing.T) {
	// Total time well past the idle timeout, but never idle for that long:
	// the idle timeout is not an overall deadline.
	c, srv := newTestClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 10; i++ {
			fmt.Fprintf(w, "{\"status\":\"Downloading\",\"progressDetail\":{\"current\":%d,\"total\":10}}\n", i)
			w.(http.Flusher).Flush()
			hold(r, 40*time.Millisecond)
		}
		fmt.Fprintln(w, `{"status":"Pull complete"}`)
	}))
	defer srv.Close()
	c.PullIdleTimeout = 200 * time.Millisecond
	c.ReadTimeout = 50 * time.Millisecond
	c.WriteTimeout = 50 * time.Millisecond
	if err := c.PullImage(context.Background(), "postgres:16"); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
}

func TestPull_CallerCancelIsNotReportedAsStall(t *testing.T) {
	c, srv := newTestClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hold(r, 5*time.Second)
	}))
	defer srv.Close()
	c.PullIdleTimeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.PullImage(ctx, "postgres:16")
	if err == nil || errors.Is(err, ErrPullStalled) {
		t.Fatalf("err = %v, want the caller's deadline, not a stall", err)
	}
}
