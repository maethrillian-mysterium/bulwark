package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// API version bounds.
//
// MinAPIVersion is the oldest Engine API bulwark talks to: Docker Engine 25
// (API 1.44), the tier 1 floor in the v1 plan. Docker 29 dropped everything
// older too, so the two agree.
//
// MaxAPIVersion is the newest API bulwark has been tested against. Against a
// newer daemon bulwark asks for this version, the way the docker CLI pins its
// own default, so a later Engine changing a request or response shape does
// not change what bulwark sends or reads. Raise it only together with a test
// run against an Engine that serves it.
const (
	MinAPIVersion = "1.44"
	MaxAPIVersion = "1.52"
)

// ErrUnsupportedRuntime is returned (wrapped) when the daemon is not a Docker
// Engine bulwark recognises, or speaks an API outside the supported range.
var ErrUnsupportedRuntime = errors.New("docker: unsupported container runtime")

// errDaemonUnavailable marks a 5xx answer to GET /version: the endpoint is
// right but the daemon behind it is not serving yet.
var errDaemonUnavailable = errors.New("docker: daemon unavailable")

// ServerVersion is the part of GET /version that negotiation reads.
type ServerVersion struct {
	// Platform is the daemon's platform name, e.g. "Docker Engine - Community".
	Platform string
	// Engine is the version of the component named "Engine" (empty when the
	// daemon reports no such component).
	Engine string
	// APIVersion is the newest API the daemon serves; MinAPIVersion the
	// oldest it still accepts.
	APIVersion    string
	MinAPIVersion string
	// Components lists every component name the daemon reported.
	Components []string
}

type versionResponse struct {
	Platform struct {
		Name string `json:"Name"`
	} `json:"Platform"`
	Components []struct {
		Name    string `json:"Name"`
		Version string `json:"Version"`
	} `json:"Components"`
	Version       string `json:"Version"`
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string `json:"MinAPIVersion"`
}

// Negotiate asks the daemon which API versions it serves, refuses a runtime
// bulwark does not recognise or an API outside [MinAPIVersion,
// MaxAPIVersion], and pins every later request to the chosen version
// (min(daemon's newest, MaxAPIVersion)).
//
// GET /version is sent unversioned: it is the one call whose answer does not
// depend on the version, and it must work before one is chosen.
func (c *Client) Negotiate(ctx context.Context) (*ServerVersion, error) {
	ctx, cancel := context.WithTimeout(ctx, c.readTimeout())
	defer cancel()
	c.APIVersion = ""
	resp, err := c.do(ctx, "GET", "/version", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden:
		// docker-socket-proxy answers 403 for a section it was not told to
		// open. VERSION is on by default there, so say which knob it is.
		return nil, fmt.Errorf("%w: GET /version: %s (behind a docker-socket-proxy? allow VERSION=1)", ErrEndpointConfig, resp.Status)
	case resp.StatusCode >= 500:
		// A proxy whose daemon is restarting; worth waiting for.
		return nil, fmt.Errorf("%w: GET /version: %s", errDaemonUnavailable, resp.Status)
	case resp.StatusCode != http.StatusOK:
		// Includes 400 from a TLS daemon spoken to in plain HTTP.
		return nil, fmt.Errorf("%w: GET /version: %s (is this a Docker API endpoint, and does it need TLS?)", ErrEndpointConfig, resp.Status)
	}
	var raw versionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("%w: decode /version response: %w", ErrEndpointConfig, err)
	}
	sv := &ServerVersion{
		Platform:      raw.Platform.Name,
		APIVersion:    raw.APIVersion,
		MinAPIVersion: raw.MinAPIVersion,
	}
	for _, comp := range raw.Components {
		sv.Components = append(sv.Components, comp.Name)
		if comp.Name == "Engine" && sv.Engine == "" {
			sv.Engine = comp.Version
		}
	}
	chosen, err := chooseAPIVersion(sv)
	if err != nil {
		return sv, err
	}
	c.APIVersion = chosen
	return sv, nil
}

// chooseAPIVersion applies the runtime and version rules to a /version
// answer. Split out so the rules are testable without a server.
func chooseAPIVersion(sv *ServerVersion) (string, error) {
	if err := checkRuntime(sv); err != nil {
		return "", err
	}
	if _, err := parseAPIVersion(sv.APIVersion); err != nil {
		return "", fmt.Errorf("%w: daemon reported API version %q: %v", ErrUnsupportedRuntime, sv.APIVersion, err)
	}
	if compareAPIVersion(sv.APIVersion, MinAPIVersion) < 0 {
		return "", fmt.Errorf("%w: Docker Engine %s serves API %s; bulwark needs API %s or newer (Docker Engine 25+)",
			ErrUnsupportedRuntime, orUnknown(sv.Engine), sv.APIVersion, MinAPIVersion)
	}
	chosen := sv.APIVersion
	if compareAPIVersion(chosen, MaxAPIVersion) > 0 {
		chosen = MaxAPIVersion
	}
	// A future Engine may stop serving the version bulwark pins. Say so
	// rather than let every call fail with a 400.
	if sv.MinAPIVersion != "" {
		if _, err := parseAPIVersion(sv.MinAPIVersion); err != nil {
			return "", fmt.Errorf("%w: daemon reported minimum API version %q: %v", ErrUnsupportedRuntime, sv.MinAPIVersion, err)
		}
		if compareAPIVersion(chosen, sv.MinAPIVersion) < 0 {
			return "", fmt.Errorf("%w: Docker Engine %s accepts API %s or newer, but this bulwark speaks at most %s; upgrade bulwark",
				ErrUnsupportedRuntime, orUnknown(sv.Engine), sv.MinAPIVersion, MaxAPIVersion)
		}
	}
	return chosen, nil
}

// checkRuntime accepts only a Docker Engine: a daemon that reports a
// component named "Engine" and nothing that names Podman. Podman's
// Docker-compatible API is close enough to look like it works and different
// enough (create defaults, health, network modes) to break a rollback, so it
// is refused rather than half-supported.
func checkRuntime(sv *ServerVersion) error {
	names := append([]string{sv.Platform}, sv.Components...)
	for _, n := range names {
		if strings.Contains(strings.ToLower(n), "podman") {
			return fmt.Errorf("%w: the daemon is Podman (%q); bulwark supports Docker Engine only", ErrUnsupportedRuntime, n)
		}
	}
	for _, n := range sv.Components {
		if n == "Engine" {
			return nil
		}
	}
	desc := sv.Platform
	if desc == "" {
		desc = strings.Join(sv.Components, ", ")
	}
	return fmt.Errorf("%w: the daemon does not identify as a Docker Engine (platform/components: %q); bulwark supports Docker Engine only",
		ErrUnsupportedRuntime, orUnknown(desc))
}

func orUnknown(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}

// parseAPIVersion splits "1.44" into [1 44]. Exactly two numeric parts.
func parseAPIVersion(v string) ([2]int, error) {
	var out [2]int
	major, minor, ok := strings.Cut(v, ".")
	if !ok || major == "" || minor == "" {
		return out, errors.New("want MAJOR.MINOR")
	}
	for i, p := range []string{major, minor} {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strconv.Itoa(n) != p {
			return out, errors.New("want MAJOR.MINOR")
		}
		out[i] = n
	}
	return out, nil
}

// compareAPIVersion orders two API versions numerically ("1.9" < "1.44").
// Both must already be valid; an unparsable one sorts as 0.0.
func compareAPIVersion(a, b string) int {
	pa, _ := parseAPIVersion(a)
	pb, _ := parseAPIVersion(b)
	for i := range pa {
		switch {
		case pa[i] < pb[i]:
			return -1
		case pa[i] > pb[i]:
			return 1
		}
	}
	return 0
}
