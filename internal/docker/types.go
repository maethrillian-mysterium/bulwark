package docker

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/registry"
)

// Container is the normalized form of a Docker container as Bulwark consumes it.
type Container struct {
	ID        string
	Name      string            // first name with the leading slash stripped
	Image     string            // image reference as recorded by Docker
	ImageID   string            // local image ID (e.g. "sha256:abc...")
	State     string            // "running", "exited", "paused", etc.
	Status    string            // human-readable status, e.g. "Up 2 hours"
	Labels    map[string]string // never nil; empty map when no labels
	CreatedAt time.Time
	// NetworkMode is HostConfig.NetworkMode from the list response; for a
	// container sharing another's network it is "container:<parent id>".
	NetworkMode string
}

// ComposeProject returns the Docker Compose project this container belongs to,
// inferred from the standard "com.docker.compose.project" label. Empty when
// the container was not created by Compose.
func (c Container) ComposeProject() string {
	return c.Labels["com.docker.compose.project"]
}

// ComposeService returns the Compose service name. Empty for non-Compose
// containers.
func (c Container) ComposeService() string {
	return c.Labels["com.docker.compose.service"]
}

// ImageInspect carries the small subset of /images/<id>/json that Bulwark needs.
type ImageInspect struct {
	ID          string
	RepoTags    []string
	RepoDigests []string
	// DescriptorDigest is the digest of the image's own manifest or index, as
	// reported by the containerd image store (API 1.48+); empty with the
	// classic store. That store drops RepoDigests once the tag moves to a
	// newer pull, and then this is the only record of what still runs.
	DescriptorDigest string
	// Labels are the image's own LABELs (Config.Labels), as baked in by the
	// image publisher. Never nil after normalize. Docker merges these into
	// every container created from the image, so they are what separates a
	// publisher-set label from an operator-set one (see OperatorLabels).
	Labels map[string]string
	// Config is the image's own runtime config (Env, Cmd, Entrypoint,
	// Labels, Volumes, ...). NewCreateConfigFromInspect diffs a
	// container's Config against it to find the user-set fields.
	Config json.RawMessage
}

// HealthStatus is the parsed value of /containers/<id>/json's State.Health.Status.
// Docker uses one of: "starting", "healthy", "unhealthy". Containers without a
// HEALTHCHECK have no Health field and yield HealthNone.
type HealthStatus int

const (
	HealthNone HealthStatus = iota
	HealthStarting
	HealthHealthy
	HealthUnhealthy
)

func (h HealthStatus) String() string {
	switch h {
	case HealthStarting:
		return "starting"
	case HealthHealthy:
		return "healthy"
	case HealthUnhealthy:
		return "unhealthy"
	default:
		return "none"
	}
}

// ContainerInspect is the subset of /containers/<id>/json needed to drive
// recreate-with-rollback. Config + HostConfig + NetworkSettings are kept as
// json.RawMessage pass-throughs; we don't introspect them but pass them
// back into POST /containers/create when recreating with a new image.
type ContainerInspect struct {
	ID              string
	Name            string // includes the leading slash exactly as Docker returns it
	Image           string // e.g. "sha256:abc..."
	ImageRef        string // the human-readable ref (e.g. "lscr.io/.../sonarr:4.0.10")
	Running         bool
	Restarting      bool      // State.Restarting: the engine is mid restart-policy restart
	RestartCount    int       // top-level RestartCount: restart-policy restarts so far
	StartedAt       time.Time // State.StartedAt: zero when absent or unparsable
	Health          HealthStatus
	Config          json.RawMessage // Cmd, Env, Labels, ExposedPorts, Image, etc.
	HostConfig      json.RawMessage // Binds, RestartPolicy, NetworkMode, etc.
	NetworkSettings json.RawMessage // Networks (used to rebuild NetworkingConfig.EndpointsConfig)
	Mounts          json.RawMessage // resolved mount points, incl. anonymous volumes absent from HostConfig
}

// NameWithoutSlash returns Name with the leading "/" stripped, matching
// Container.Name semantics.
func (c *ContainerInspect) NameWithoutSlash() string {
	if c == nil {
		return ""
	}
	return strings.TrimPrefix(c.Name, "/")
}

// HealthcheckStartPeriod returns the StartPeriod field of the
// container's Healthcheck config, when one is defined. The value is
// parsed straight out of the Config raw JSON Bulwark already keeps
// around for re-creation; we don't need a second inspect call.
//
// Returns (0, false) when there's no Healthcheck, no StartPeriod, or
// the JSON is malformed. Bulwark's caller treats false as "no
// override" — fall through to the daemon-wide StartupGrace default.
func (c *ContainerInspect) HealthcheckStartPeriod() (time.Duration, bool) {
	if c == nil || len(c.Config) == 0 {
		return 0, false
	}
	var cfg struct {
		Healthcheck *struct {
			StartPeriod time.Duration `json:"StartPeriod"`
		} `json:"Healthcheck"`
	}
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return 0, false
	}
	if cfg.Healthcheck == nil || cfg.Healthcheck.StartPeriod <= 0 {
		return 0, false
	}
	return cfg.Healthcheck.StartPeriod, true
}

// Docker's HEALTHCHECK defaults, used by the engine when a field is zero.
const (
	DefaultHealthcheckInterval = 30 * time.Second
	DefaultHealthcheckTimeout  = 30 * time.Second
)

// HealthcheckFirstProbe returns the longest the engine can take to report
// the FIRST probe result of the container's HEALTHCHECK: start_period +
// interval + probe timeout, with Docker's defaults (interval 30s, timeout
// 30s, start_period 0) for zero fields. Until then the status is "starting".
// Returns (0, false) when there is no active HEALTHCHECK (none, "NONE", or
// malformed JSON). The sum saturates rather than overflowing.
func (c *ContainerInspect) HealthcheckFirstProbe() (time.Duration, bool) {
	if c == nil || len(c.Config) == 0 {
		return 0, false
	}
	var cfg struct {
		Healthcheck *struct {
			Test        []string      `json:"Test"`
			Interval    time.Duration `json:"Interval"`
			Timeout     time.Duration `json:"Timeout"`
			StartPeriod time.Duration `json:"StartPeriod"`
		} `json:"Healthcheck"`
	}
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return 0, false
	}
	h := cfg.Healthcheck
	if h == nil || len(h.Test) == 0 || h.Test[0] == "NONE" {
		return 0, false
	}
	interval, timeout, start := h.Interval, h.Timeout, h.StartPeriod
	if interval <= 0 {
		interval = DefaultHealthcheckInterval
	}
	if timeout <= 0 {
		timeout = DefaultHealthcheckTimeout
	}
	if start < 0 {
		start = 0
	}
	const maxDur = time.Duration(1<<63 - 1)
	if start > maxDur/4 || interval > maxDur/4 || timeout > maxDur/4 {
		return maxDur, true
	}
	return start + interval + timeout, true
}

// DigestFor returns the registry-side digest the image records for the given
// repository. Both sides are compared in canonical form, because Docker drops
// Docker Hub's host and "library/" prefix: an image pulled as
// "docker.io/library/busybox:1.36" is recorded as "busybox@sha256:...", while
// "lscr.io/linuxserver/sonarr" is recorded in full.
//
// An image can record several digests of one repository (its index was
// republished while this platform's image stayed the same), in no meaningful
// order. The first digest in prefer that is recorded wins, so a caller that
// passes the registry's current digest gets it back whenever the running image
// already has it; otherwise the first recorded digest is returned.
//
// Returns "" when no matching digest is recorded: the running digest is
// unknown, which is neither an error nor "no update".
func (i *ImageInspect) DigestFor(repository string, prefer ...string) string {
	if i == nil {
		return ""
	}
	if len(i.RepoDigests) == 0 {
		return i.DescriptorDigest
	}
	want, err := registry.Parse(repository)
	if err != nil {
		return ""
	}
	var recorded []string
	for _, d := range i.RepoDigests {
		if ref, err := registry.Parse(d); err == nil && ref.Digest != "" && ref.FullName() == want.FullName() {
			recorded = append(recorded, ref.Digest)
		}
	}
	for _, p := range prefer {
		if slices.Contains(recorded, p) {
			return p
		}
	}
	if len(recorded) == 0 {
		return ""
	}
	return recorded[0]
}
