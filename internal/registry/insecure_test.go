package registry

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testDigest = "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func digestHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Content-Digest", testDigest)
	})
}

func quietLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, nil))
}

func TestNormalizeInsecureHostRefusals(t *testing.T) {
	for _, bad := range []string{
		"", " ", "registry.example.com ", " registry.example.com", "reg istry.example.com",
		"*", "*.example.com", "registry.example.?om", "[::1]", "[::1]:5000", "::1",
		"http://registry.example.com", "https://registry.example.com:5000",
		"registry.example.com/path", "user" + "@registry.example.com", "registry.example.com:",
		"registry.example.com:0", "registry.example.com:99999", "registry.example.com:abc",
		"registry.example.com:05000", ".example.com", "example..com", "example.com.",
		"docker.io", "Docker.IO", "index.docker.io", "registry-1.docker.io", "registry-1.docker.io:443",
		"registry.hub.docker.com", "ex_ample.com",
	} {
		if got, err := NormalizeInsecureHost(bad); err == nil {
			t.Errorf("NormalizeInsecureHost(%q) = %q, want error", bad, got)
		}
	}
	for in, want := range map[string]string{
		"registry.example.com":      "registry.example.com",
		"Registry.Example.COM:5000": "registry.example.com:5000",
		"192.0.2.10:5000":           "192.0.2.10:5000",
		"localhost":                 "localhost",
	} {
		got, err := NormalizeInsecureHost(in)
		if err != nil || got != want {
			t.Errorf("NormalizeInsecureHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestNormalizeInsecureHostsDuplicatesAndOverlap(t *testing.T) {
	if _, _, err := NormalizeInsecureHosts([]string{"a.example.com", "A.example.com"}, nil); err == nil {
		t.Error("duplicate in one list must fail")
	}
	if _, _, err := NormalizeInsecureHosts([]string{"a.example.com"}, []string{"a.example.com"}); err == nil || !strings.Contains(err.Error(), "both") {
		t.Errorf("host in both lists must fail, got %v", err)
	}
	// Same host, different port is a different registry.
	p, i, err := NormalizeInsecureHosts([]string{"a.example.com"}, []string{"a.example.com:5000"})
	if err != nil || len(p) != 1 || len(i) != 1 {
		t.Errorf("distinct ports must be allowed: %v %v %v", p, i, err)
	}
	if p, i, err := NormalizeInsecureHosts(nil, nil); err != nil || p != nil || i != nil {
		t.Errorf("empty lists = %v %v %v", p, i, err)
	}
	if _, _, err := NormalizeInsecureHosts(nil, []string{"docker.io"}); err == nil {
		t.Error("docker.io in insecure_tls must fail")
	}
}

func TestEndpointSchemeExactMatchOnly(t *testing.T) {
	c := New()
	if got := c.endpoint("registry.example.com", "/v2/"); got != "https://registry.example.com/v2/" {
		t.Fatalf("default endpoint = %q, want https", got)
	}
	var buf bytes.Buffer
	if err := c.SetInsecure([]string{"Registry.Example.com"}, nil, quietLogger(&buf)); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"registry.example.com":               "http://",
		"REGISTRY.example.com":               "http://", // case-insensitive host
		"evil.registry.example.com":          "https://",
		"registry.example.com:5000":          "https://", // port is significant
		"registry.example.com.evil.net":      "https://",
		"notregistry.example.com":            "https://",
		"registry-1.docker.io":               "https://",
		"registry.example.com" + "@evil.net": "https://",
		"":                                   "https://",
	} {
		if got := c.endpoint(host, "/v2/"); !strings.HasPrefix(got, want) {
			t.Errorf("endpoint(%q) = %q, want prefix %s", host, got, want)
		}
	}
}

func TestPlainHTTPUsedOnlyForListedHost(t *testing.T) {
	srv := httptest.NewServer(digestHandler())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	ref := Reference{Registry: host, Repository: "app", Tag: "1"}

	// Not listed: Bulwark speaks https to a plain-HTTP server and fails closed.
	c := New()
	if _, err := c.Resolve(context.Background(), ref); err == nil {
		t.Fatal("plain-HTTP registry must be unreachable unless named in registries.plain_http")
	}
	// Listed: works.
	var buf bytes.Buffer
	if err := c.SetInsecure([]string{host}, nil, quietLogger(&buf)); err != nil {
		t.Fatal(err)
	}
	d, err := c.Resolve(context.Background(), ref)
	if err != nil || d != testDigest {
		t.Fatalf("Resolve = %q, %v", d, err)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), host) {
		t.Fatalf("expected a WARN naming the host, got %q", buf.String())
	}
	// A different port on the same machine is not covered.
	other := Reference{Registry: strings.Split(host, ":")[0] + ":1", Repository: "app", Tag: "1"}
	if got := c.endpoint(other.Registry, "/v2/"); strings.HasPrefix(got, "http://") {
		t.Fatalf("unlisted port got plain http: %s", got)
	}
}

func TestInsecureTLSSkipsVerifyOnlyForListedHost(t *testing.T) {
	srv := httptest.NewTLSServer(digestHandler())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	ref := Reference{Registry: host, Repository: "app", Tag: "1"}

	c := New() // default: certificate verification on, self-signed cert refused
	if _, err := c.Resolve(context.Background(), ref); err == nil {
		t.Fatal("self-signed registry must fail verification unless named in registries.insecure_tls")
	}
	// Listing a different host:port does not help.
	var buf bytes.Buffer
	if err := c.SetInsecure(nil, []string{"127.0.0.1:1"}, quietLogger(&buf)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve(context.Background(), ref); err == nil {
		t.Fatal("insecure_tls for another host must not disable verification here")
	}
	// Exactly named: works, and WARNs.
	buf.Reset()
	if err := c.SetInsecure(nil, []string{host}, quietLogger(&buf)); err != nil {
		t.Fatal(err)
	}
	d, err := c.Resolve(context.Background(), ref)
	if err != nil || d != testDigest {
		t.Fatalf("Resolve = %q, %v", d, err)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), host) {
		t.Fatalf("expected a WARN naming the host, got %q", buf.String())
	}
	// The shared verifying client was not modified.
	if c.HTTPClient.Transport != nil {
		t.Fatal("the default HTTPClient transport must stay untouched")
	}
	if err := c.Ping(context.Background(), host); err != nil {
		t.Fatalf("Ping on insecure host: %v", err)
	}
}

func TestInsecureTLSRefusesRedirectToOtherHost(t *testing.T) {
	other := httptest.NewTLSServer(digestHandler())
	defer other.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer redir.Close()
	host := strings.TrimPrefix(redir.URL, "https://")
	c := New()
	if err := c.SetInsecure(nil, []string{host}, quietLogger(&bytes.Buffer{})); err != nil {
		t.Fatal(err)
	}
	_, err := c.Resolve(context.Background(), Reference{Registry: host, Repository: "app", Tag: "1"})
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("redirect off the insecure host must be refused, got %v", err)
	}
}

func TestSetInsecureRejectsBadLists(t *testing.T) {
	c := New()
	if err := c.SetInsecure([]string{"*.example.com"}, nil, nil); err == nil {
		t.Fatal("wildcard must be refused")
	}
	if c.endpoint("x.example.com", "/") != "https://x.example.com/" {
		t.Fatal("a refused list must leave the client on https")
	}
}

// Review L4: an insecure_tls registry may not redirect to cleartext unless the
// host is also in plain_http.
func TestInsecureTLSRefusesSchemeDowngradeRedirect(t *testing.T) {
	c := New()
	if err := c.SetInsecure(nil, []string{"reg.example.com:5000"}, quietLogger(&bytes.Buffer{})); err != nil {
		t.Fatal(err)
	}
	check := c.httpFor("reg.example.com:5000").CheckRedirect
	req := func(u string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, u, nil)
		return r
	}
	if err := check(req("http://reg.example.com:5000/v2/"), nil); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("downgrade to http must be refused, got %v", err)
	}
	if err := check(req("https://reg.example.com:5000/v2/"), nil); err != nil {
		t.Fatalf("https redirect to the same host must pass: %v", err)
	}
	// Named in plain_http as well: http is the operator's explicit choice.
	c2 := New()
	if err := c2.SetInsecure(nil, []string{"reg.example.com:5000"}, quietLogger(&bytes.Buffer{})); err != nil {
		t.Fatal(err)
	}
	// (SetInsecure rejects overlapping lists, so set the lookup directly.)
	c2.plainHTTP = map[string]bool{"reg.example.com:5000": true}
	if err := c2.httpFor("reg.example.com:5000").CheckRedirect(req("http://reg.example.com:5000/v2/"), nil); err != nil {
		t.Fatalf("http redirect for a plain_http host must pass: %v", err)
	}
}

// Review L5: the insecure client keeps the configured client's transport
// settings instead of starting from http.DefaultTransport.
func TestInsecureClientClonesConfiguredTransport(t *testing.T) {
	c := New()
	c.HTTPClient.Transport = &http.Transport{MaxIdleConnsPerHost: 37}
	if err := c.SetInsecure(nil, []string{"reg.example.com:5000"}, quietLogger(&bytes.Buffer{})); err != nil {
		t.Fatal(err)
	}
	hc := c.httpFor("reg.example.com:5000")
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.MaxIdleConnsPerHost != 37 {
		t.Fatalf("insecure transport = %#v, want a clone of the configured one", hc.Transport)
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("clone must skip verification")
	}
	if cfg := c.HTTPClient.Transport.(*http.Transport).TLSClientConfig; cfg != nil && cfg.InsecureSkipVerify {
		t.Fatal("the configured transport itself must keep verifying")
	}
}
