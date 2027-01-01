// Package docker is a minimal client for the local Docker Engine socket.
// It speaks the documented HTTP API directly rather than depending on the
// Docker SDK — the SDK pulls in containerd, gRPC, and friends, which would
// roughly 10x our binary size for the three endpoints we actually use.
//
// We support only the read-only operations Bulwark needs at this stage:
// listing containers and inspecting their images. Update operations (pull,
// stop, start, recreate) come in a later phase.
package docker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultSocketPath is where the Docker daemon listens on Linux. macOS Desktop
// and Podman expose the socket at different paths; users override via Config.
const DefaultSocketPath = "/var/run/docker.sock"

// Client talks to a Docker Engine over either a Unix socket (production) or
// an HTTP endpoint (BaseURL — used by tests against an httptest.Server).
//
// The HTTP client carries no overall timeout: each call bounds itself
// (see timeouts.go), because a stop legitimately waits out the
// container's grace period and a pull streams for as long as it makes
// progress. A caller's context deadline still applies on top.
type Client struct {
	HTTPClient *http.Client
	BaseURL    string // e.g. "http://docker" for socket transport, or the test server URL

	// ReadTimeout bounds a short read (ping, list, inspect). Zero means
	// DefaultReadTimeout.
	ReadTimeout time.Duration
	// WriteTimeout bounds a container write that does not wait on the
	// container itself (create, start, rename, remove). Zero means
	// DefaultWriteTimeout.
	WriteTimeout time.Duration
	// StopMargin is added to a stop's grace period to get the stop
	// call's deadline. Zero means DefaultStopMargin.
	StopMargin time.Duration
	// PullIdleTimeout fails a pull that sends nothing for this long.
	// Zero means DefaultPullIdleTimeout.
	PullIdleTimeout time.Duration

	// APIVersion, once Negotiate has set it, prefixes every request path
	// ("/v1.52/containers/json"), so the daemon answers in the shape this
	// version documents. Empty sends unversioned paths (the daemon's
	// newest API); only tests and GET /version itself do that.
	APIVersion string

	// basicAuth is userinfo taken out of the host, sent as an
	// Authorization header so it never appears in a URL, a log line or an
	// error (Go's URL errors mask only the password part).
	basicAuth *url.Userinfo
}

// noRedirects stops the client following a redirect: the Docker API never
// sends one, and following it could carry the basic-auth header to another
// port or from https to http on the same host name.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// splitUserinfo removes userinfo from a base URL.
func splitUserinfo(base string) (string, *url.Userinfo) {
	u, err := url.Parse(base)
	if err != nil || u.User == nil {
		return base, nil
	}
	ui := u.User
	u.User = nil
	return strings.TrimRight(u.String(), "/"), ui
}

// New returns a Client configured to talk to Docker without TLS. The host
// may be:
//
//   - ""                 the local Unix socket at DefaultSocketPath
//   - "/path/docker.sock" a Unix socket at that path
//   - "unix:///path"      a Unix socket at that path
//   - "tcp://host:port"   a TCP endpoint, e.g. a docker-socket-proxy
//   - "http(s)://host"    an HTTP endpoint (also used by tests)
//
// TCP/HTTP endpoints let Bulwark reach the daemon through a
// docker-socket-proxy instead of bind-mounting the raw /var/run/docker.sock,
// so a compromised Bulwark cannot drive the Docker daemon directly.
//
// New does not discover or negotiate. Production code uses Connect, which
// finds the endpoint like the docker CLI, wires TLS and pins the API
// version; New stays for tests and for callers that already hold a host.
func New(host string) *Client {
	return newClient(host, nil)
}

// newClient builds the transport for host. A non-nil tc turns tcp:// into
// https:// and is used for https://; callers (NewForEndpoint) have already
// refused TLS on unix:// and http://.
func newClient(host string, tc *tls.Config) *Client {
	if host == "" {
		host = DefaultSocketPath
	}
	switch {
	case strings.HasPrefix(host, "tcp://"):
		scheme := "http://"
		if tc != nil {
			scheme = "https://"
		}
		c := &Client{HTTPClient: &http.Client{Transport: tcpTransport(tc), CheckRedirect: noRedirects}}
		c.BaseURL, c.basicAuth = splitUserinfo(scheme + strings.TrimRight(strings.TrimPrefix(host, "tcp://"), "/"))
		return c
	case strings.HasPrefix(host, "http://"), strings.HasPrefix(host, "https://"):
		c := &Client{HTTPClient: &http.Client{Transport: tcpTransport(tc), CheckRedirect: noRedirects}}
		c.BaseURL, c.basicAuth = splitUserinfo(strings.TrimRight(host, "/"))
		return c
	}
	// Unix-socket transport (production default). The "unix://" scheme, if
	// present, is stripped to the bare socket path.
	socketPath := strings.TrimPrefix(host, "unix://")
	t := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "unix", socketPath)
		},
		IdleConnTimeout: 30 * time.Second,
	}
	return &Client{
		HTTPClient: &http.Client{Transport: t},
		// The host portion is meaningless for Unix-socket transports; Docker
		// ignores it. "http://docker" makes it obvious in logs this is the
		// daemon and not a generic localhost service.
		BaseURL: "http://docker",
	}
}

// dialTimeout bounds connecting to the daemon or socket proxy.
const dialTimeout = 5 * time.Second

func tcpTransport(tc *tls.Config) *http.Transport {
	return &http.Transport{
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
}

// Ping verifies the Docker daemon is reachable. Useful as a health check on
// startup so we can give a clean error message ("permission denied — add the
// running user to the docker group") instead of a confusing late failure.
func (c *Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.readTimeout())
	defer cancel()
	resp, err := c.do(ctx, "GET", "/_ping", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker: ping: %s", resp.Status)
	}
	return nil
}

// ListContainers returns the containers managed by the daemon. When all is
// false, only running containers are returned (matching `docker ps`).
func (c *Client) ListContainers(ctx context.Context, all bool) ([]Container, error) {
	q := url.Values{}
	if all {
		q.Set("all", "true")
	}
	path := "/containers/json"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	ctx, cancel := context.WithTimeout(ctx, c.readTimeout())
	defer cancel()
	resp, err := c.do(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker: list containers: %s", resp.Status)
	}

	var raw []containerListItem
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("docker: decode list response: %w", err)
	}
	out := make([]Container, 0, len(raw))
	for _, item := range raw {
		out = append(out, item.normalize())
	}
	return out, nil
}

// InspectImage returns the digest-bearing metadata for an image, identified
// by either its sha256 ID or a name. Returns (nil, nil) if Docker reports
// 404 — useful for distinguishing "image not present locally" from genuine
// errors.
func (c *Client) InspectImage(ctx context.Context, idOrRef string) (*ImageInspect, error) {
	if idOrRef == "" {
		return nil, errors.New("docker: InspectImage requires a non-empty id or reference")
	}
	ctx, cancel := context.WithTimeout(ctx, c.readTimeout())
	defer cancel()
	resp, err := c.do(ctx, "GET", "/images/"+url.PathEscape(idOrRef)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker: inspect image %s: %s", idOrRef, resp.Status)
	}

	var raw imageInspect
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("docker: read inspect response: %w", err)
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("docker: decode inspect response: %w", err)
	}
	// Keep the whole Config block too: recreate diffs a container's Config
	// against it (NewCreateConfigFromInspect).
	var rawCfg struct {
		Config json.RawMessage `json:"Config"`
	}
	if err := json.Unmarshal(body, &rawCfg); err != nil {
		return nil, fmt.Errorf("docker: decode inspect response: %w", err)
	}
	out := raw.normalize()
	out.Config = rawCfg.Config
	return out, nil
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	wirePath := path
	if c.APIVersion != "" {
		wirePath = "/v" + c.APIVersion + path
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+wirePath, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.basicAuth != nil {
		pw, _ := c.basicAuth.Password()
		req.SetBasicAuth(c.basicAuth.Username(), pw)
	}
	// Docker Engine 29.x rejects a request that carries a body without a
	// parseable Content-Type ("400 malformed Content-Type header ():
	// mime: no media type"). Every body Bulwark sends is JSON. NewRequest
	// maps an empty bytes/strings reader to http.NoBody, so bodyless calls
	// stay header-free.
	if req.Body != nil && req.Body != http.NoBody {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			// Name the call: a bare "context deadline exceeded" does not
			// say which step of an update ran out of time.
			op, _, _ := strings.Cut(path, "?")
			return nil, fmt.Errorf("docker: %s %s: timed out: %w", method, op, err)
		}
		return nil, normalizeNetError(err)
	}
	return resp, nil
}

// normalizeNetError translates the most common confusing transport errors
// into messages users can act on.
func normalizeNetError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connect: permission denied"):
		return fmt.Errorf("docker: permission denied connecting to socket — add the running user to the docker group, or run with appropriate permissions: %w", err)
	case strings.Contains(msg, "connect: no such file or directory"):
		return fmt.Errorf("docker: socket not found — is the Docker daemon running? Override the path with --docker-host: %w", err)
	default:
		return err
	}
}

// containerListItem mirrors the on-the-wire JSON returned by /containers/json.
// We keep the wire shape internal and expose only the normalized Container
// type to callers, so changes upstream don't ripple through Bulwark.
type containerListItem struct {
	ID         string            `json:"Id"`
	Names      []string          `json:"Names"`
	Image      string            `json:"Image"`
	ImageID    string            `json:"ImageID"`
	Command    string            `json:"Command"`
	Created    int64             `json:"Created"`
	State      string            `json:"State"`
	Status     string            `json:"Status"`
	Labels     map[string]string `json:"Labels"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
}

func (item containerListItem) normalize() Container {
	name := ""
	if len(item.Names) > 0 {
		name = strings.TrimPrefix(item.Names[0], "/")
	}
	labels := item.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return Container{
		ID:          item.ID,
		Name:        name,
		Image:       item.Image,
		ImageID:     item.ImageID,
		State:       item.State,
		Status:      item.Status,
		Labels:      labels,
		CreatedAt:   time.Unix(item.Created, 0).UTC(),
		NetworkMode: item.HostConfig.NetworkMode,
	}
}

// imageInspect mirrors /images/<id>/json. We extract only what we need.
type imageInspect struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Config      struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	Descriptor struct {
		Digest string `json:"digest"`
	} `json:"Descriptor"`
}

func (i imageInspect) normalize() *ImageInspect {
	labels := make(map[string]string, len(i.Config.Labels))
	for k, v := range i.Config.Labels {
		labels[k] = v
	}
	return &ImageInspect{
		ID:               i.ID,
		RepoTags:         append([]string(nil), i.RepoTags...),
		RepoDigests:      append([]string(nil), i.RepoDigests...),
		DescriptorDigest: i.Descriptor.Digest,
		Labels:           labels,
	}
}
