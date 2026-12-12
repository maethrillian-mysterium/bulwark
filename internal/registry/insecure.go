package registry

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
)

// Insecure registry access is OFF by default and per-host: a registry is
// spoken to over plain HTTP, or over TLS without certificate verification,
// only when an operator names that exact host[:port] in registries.plain_http
// or registries.insecure_tls. Matching is exact (case-insensitive host, port
// significant): "registry.example.com" does not cover
// "evil.registry.example.com" or "registry.example.com:5000".

// dockerHubHosts are never allowed in either list: Docker Hub must always be
// reached over verified TLS.
var dockerHubHosts = map[string]bool{
	"docker.io":               true,
	"index.docker.io":         true,
	"registry-1.docker.io":    true,
	"registry.hub.docker.com": true,
	"hub.docker.com":          true,
}

// NormalizeInsecureHost validates one registries.plain_http / insecure_tls
// entry and returns its canonical (lower-case) host[:port] form. The entry
// must be an explicitly named bare host or host:port: no wildcards, scheme,
// path, userinfo, whitespace, or Docker Hub name.
func NormalizeInsecureHost(entry string) (string, error) {
	if entry == "" {
		return "", errors.New("entry is empty")
	}
	if strings.TrimSpace(entry) != entry || strings.ContainsAny(entry, " \t\r\n") {
		return "", fmt.Errorf("%q contains whitespace", entry)
	}
	if strings.ContainsAny(entry, "*?[]") {
		return "", fmt.Errorf("%q: wildcards are not allowed; name each registry explicitly", entry)
	}
	if strings.Contains(entry, "://") {
		return "", fmt.Errorf("%q: give a bare host[:port], not a URL (no scheme)", entry)
	}
	if strings.ContainsAny(entry, "/\\@#%") {
		return "", fmt.Errorf("%q: give a bare host[:port] (no path, userinfo or escapes)", entry)
	}
	host, port := entry, ""
	if i := strings.IndexByte(entry, ':'); i >= 0 {
		host, port = entry[:i], entry[i+1:]
		if strings.Contains(port, ":") {
			return "", fmt.Errorf("%q: IPv6 literals are not supported; use a DNS name or IPv4 address", entry)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", fmt.Errorf("%q: invalid port", entry)
		}
	}
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("%q: invalid host", entry)
	}
	host = strings.ToLower(host)
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return "", fmt.Errorf("%q: invalid host character %q", entry, r)
		}
	}
	if dockerHubHosts[host] {
		return "", fmt.Errorf("%q: Docker Hub must always use verified TLS", entry)
	}
	if port != "" {
		host += ":" + port
	}
	return host, nil
}

// NormalizeInsecureHosts validates both lists and returns their canonical
// forms. A host may not appear twice or in both lists.
func NormalizeInsecureHosts(plainHTTP, insecureTLS []string) (plain, insecure []string, err error) {
	seen := map[string]string{}
	norm := func(list []string, name string) ([]string, error) {
		var out []string
		for i, e := range list {
			h, err := NormalizeInsecureHost(e)
			if err != nil {
				return nil, fmt.Errorf("registries.%s[%d]: %w", name, i, err)
			}
			if prev, dup := seen[h]; dup {
				if prev == name {
					return nil, fmt.Errorf("registries.%s[%d]: %q is listed twice", name, i, h)
				}
				return nil, fmt.Errorf("registries.%s[%d]: %q is in both registries.%s and registries.%s; pick one", name, i, h, prev, name)
			}
			seen[h] = name
			out = append(out, h)
		}
		return out, nil
	}
	if plain, err = norm(plainHTTP, "plain_http"); err != nil {
		return nil, nil, err
	}
	if insecure, err = norm(insecureTLS, "insecure_tls"); err != nil {
		return nil, nil, err
	}
	return plain, insecure, nil
}

// SetInsecure enables plain HTTP for the plainHTTP hosts and unverified TLS
// for the insecureTLS hosts (and only those), after validating both lists. It
// logs one loud WARN per host. Call before the client is used.
func (c *Client) SetInsecure(plainHTTP, insecureTLS []string, logger *slog.Logger) error {
	plain, insecure, err := NormalizeInsecureHosts(plainHTTP, insecureTLS)
	if err != nil {
		return err
	}
	if logger == nil {
		logger = slog.Default()
	}
	c.plainHTTP = make(map[string]bool, len(plain))
	for _, h := range plain {
		c.plainHTTP[h] = true
		logger.Warn("registries: INSECURE plain HTTP enabled for registry; traffic, credentials and digests are unencrypted and can be tampered with (registries.plain_http)", "host", h)
	}
	c.insecureTLS = make(map[string]bool, len(insecure))
	for _, h := range insecure {
		c.insecureTLS[h] = true
		logger.Warn("registries: INSECURE TLS verification disabled for registry; its identity is not checked and traffic can be intercepted (registries.insecure_tls)", "host", h)
	}
	c.insecureClient = nil
	return nil
}

// isPlainHTTP reports whether host (host[:port], any case) is exactly one of
// the configured plain-HTTP registries.
func (c *Client) isPlainHTTP(host string) bool {
	return c.plainHTTP[strings.ToLower(host)]
}

func (c *Client) isInsecureTLS(host string) bool {
	return c.insecureTLS[strings.ToLower(host)]
}

// httpFor returns the HTTP client to use for host: a client that skips TLS
// verification when host is exactly an insecure_tls registry, otherwise the
// verifying HTTPClient.
func (c *Client) httpFor(host string) *http.Client {
	if !c.isInsecureTLS(host) {
		return c.HTTPClient
	}
	c.tokensMu.Lock()
	defer c.tokensMu.Unlock()
	if c.insecureClient != nil {
		return c.insecureClient
	}
	// Keep the configured client's transport settings (proxy, dialer,
	// timeouts); only the TLS verification differs.
	var tr *http.Transport
	if base, ok := c.HTTPClient.Transport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Deliberate, operator-opted, per-host (registries.insecure_tls): this
		// client is only ever selected for hosts named in that list, and its
		// redirects are confined to them (see CheckRedirect).
		InsecureSkipVerify: true, // #nosec G402 -- explicit operator opt-in for named hosts only
	}
	var timeout = c.HTTPClient.Timeout
	c.insecureClient = &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("registry: stopped after 10 redirects")
			}
			if !c.isInsecureTLS(req.URL.Host) {
				return fmt.Errorf("registry: refusing redirect from an insecure_tls registry to %s", req.URL.Hostname())
			}
			// No silent downgrade to cleartext: http:// only for a registry
			// the operator also named in plain_http.
			if req.URL.Scheme != "https" && !(req.URL.Scheme == "http" && c.isPlainHTTP(req.URL.Host)) {
				return fmt.Errorf("registry: refusing non-https redirect from an insecure_tls registry to %s", req.URL.Hostname())
			}
			return nil
		},
	}
	return c.insecureClient
}
