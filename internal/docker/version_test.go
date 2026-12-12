package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeDaemon serves GET /version with the given body and records every
// other request path, so tests can see the version prefix in use.
type fakeDaemon struct {
	mu      sync.Mutex
	paths   []string
	version any
	status  int
}

func (f *fakeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	if r.URL.Path == "/version" {
		if f.status != 0 {
			w.WriteHeader(f.status)
			return
		}
		_ = json.NewEncoder(w).Encode(f.version)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/containers/json") {
		_, _ = w.Write([]byte("[]"))
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (f *fakeDaemon) lastPath() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paths[len(f.paths)-1]
}

// dockerVersion is a Docker Engine /version answer, as Engine 25+ sends it.
func dockerVersion(api, minAPI string) map[string]any {
	return map[string]any{
		"Platform": map[string]any{"Name": "Docker Engine - Community"},
		"Components": []map[string]any{
			{"Name": "Engine", "Version": "29.0.4"},
			{"Name": "containerd", "Version": "v2.1.4"},
			{"Name": "runc", "Version": "1.3.0"},
		},
		"Version":       "29.0.4",
		"ApiVersion":    api,
		"MinAPIVersion": minAPI,
	}
}

// podmanVersion is what Podman's Docker-compatible API returns.
func podmanVersion() map[string]any {
	return map[string]any{
		"Platform": map[string]any{"Name": "linux/amd64/fedora-40"},
		"Components": []map[string]any{
			{"Name": "Podman Engine", "Version": "5.2.2"},
			{"Name": "Conmon", "Version": "conmon version 2.1.12"},
		},
		"Version":       "5.2.2",
		"ApiVersion":    "1.44",
		"MinAPIVersion": "1.24",
	}
}

func negotiateAgainst(t *testing.T, version any) (*Client, *fakeDaemon, *ServerVersion, error) {
	t.Helper()
	fd := &fakeDaemon{version: version}
	srv := httptest.NewServer(fd)
	t.Cleanup(srv.Close)
	c := New(srv.URL)
	sv, err := c.Negotiate(context.Background())
	return c, fd, sv, err
}

func TestNegotiate_RefusesAPI143(t *testing.T) {
	c, _, _, err := negotiateAgainst(t, dockerVersion("1.43", "1.12"))
	if !errors.Is(err, ErrUnsupportedRuntime) {
		t.Fatalf("err = %v, want ErrUnsupportedRuntime", err)
	}
	if !strings.Contains(err.Error(), "1.44") || !strings.Contains(err.Error(), "Docker Engine 25") {
		t.Errorf("error should name the minimum: %v", err)
	}
	if c.APIVersion != "" {
		t.Errorf("APIVersion = %q after refusal, want empty", c.APIVersion)
	}
}

func TestNegotiate_Accepts144AndPinsIt(t *testing.T) {
	c, fd, sv, err := negotiateAgainst(t, dockerVersion("1.44", "1.24"))
	if err != nil {
		t.Fatal(err)
	}
	if c.APIVersion != "1.44" || sv.Engine != "29.0.4" {
		t.Fatalf("APIVersion = %q, Engine = %q", c.APIVersion, sv.Engine)
	}
	if _, err := c.ListContainers(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if got := fd.lastPath(); got != "/v1.44/containers/json" {
		t.Errorf("request path = %q, want /v1.44/containers/json", got)
	}
}

func TestNegotiate_LatestIsCappedAtMax(t *testing.T) {
	c, fd, _, err := negotiateAgainst(t, dockerVersion("1.56", "1.44"))
	if err != nil {
		t.Fatal(err)
	}
	if c.APIVersion != MaxAPIVersion {
		t.Fatalf("APIVersion = %q, want %q", c.APIVersion, MaxAPIVersion)
	}
	if _, err := c.ListContainers(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if got, want := fd.lastPath(), "/v"+MaxAPIVersion+"/containers/json"; got != want {
		t.Errorf("request path = %q, want %q", got, want)
	}
}

func TestNegotiate_ExactlyMax(t *testing.T) {
	c, _, _, err := negotiateAgainst(t, dockerVersion(MaxAPIVersion, "1.44"))
	if err != nil || c.APIVersion != MaxAPIVersion {
		t.Fatalf("APIVersion = %q, err = %v", c.APIVersion, err)
	}
}

func TestNegotiate_RefusesPodman(t *testing.T) {
	_, _, _, err := negotiateAgainst(t, podmanVersion())
	if !errors.Is(err, ErrUnsupportedRuntime) || !strings.Contains(err.Error(), "Podman") {
		t.Fatalf("err = %v, want a Podman refusal", err)
	}
}

func TestNegotiate_RefusesUnrecognisedRuntime(t *testing.T) {
	v := map[string]any{
		"Platform":   map[string]any{"Name": "SomeOtherRuntime"},
		"Components": []map[string]any{{"Name": "Daemon", "Version": "1.0"}},
		"ApiVersion": "1.47",
	}
	_, _, _, err := negotiateAgainst(t, v)
	if !errors.Is(err, ErrUnsupportedRuntime) || !strings.Contains(err.Error(), "SomeOtherRuntime") {
		t.Fatalf("err = %v, want an unrecognised-runtime refusal naming the platform", err)
	}
}

func TestNegotiate_RefusesWhenDaemonDroppedOurMax(t *testing.T) {
	_, _, _, err := negotiateAgainst(t, dockerVersion("1.70", "1.60"))
	if !errors.Is(err, ErrUnsupportedRuntime) || !strings.Contains(err.Error(), "upgrade bulwark") {
		t.Fatalf("err = %v, want an upgrade-bulwark refusal", err)
	}
}

func TestNegotiate_RefusesMalformedVersion(t *testing.T) {
	for _, v := range []string{"", "1", "1.x", "v1.44", "1.44.1", "1.044"} {
		_, _, _, err := negotiateAgainst(t, dockerVersion(v, ""))
		if !errors.Is(err, ErrUnsupportedRuntime) {
			t.Errorf("ApiVersion %q: err = %v, want refusal", v, err)
		}
	}
}

func TestNegotiate_SocketProxy403NamesTheKnob(t *testing.T) {
	fd := &fakeDaemon{status: http.StatusForbidden}
	srv := httptest.NewServer(fd)
	defer srv.Close()
	_, err := New(srv.URL).Negotiate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "VERSION=1") {
		t.Fatalf("err = %v, want a hint about VERSION=1", err)
	}
}

func TestNegotiate_VersionCallIsUnversioned(t *testing.T) {
	c, fd, _, err := negotiateAgainst(t, dockerVersion("1.47", "1.24"))
	if err != nil {
		t.Fatal(err)
	}
	// Renegotiating must not ask /v1.47/version.
	if _, err := c.Negotiate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := fd.lastPath(); got != "/version" {
		t.Errorf("second negotiation hit %q, want /version", got)
	}
}

func TestCompareAPIVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.9", "1.44", -1},
		{"1.44", "1.44", 0},
		{"1.52", "1.44", 1},
		{"2.0", "1.99", 1},
	}
	for _, c := range cases {
		if got := compareAPIVersion(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
