package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// PullImage pulls the image referenced by ref from its registry. The Docker
// API streams newline-delimited JSON progress messages; if the final
// message contains "errorDetail", the pull failed.
//
// Authentication is not implemented at this layer — public registries only.
// Private-registry pulls require the X-Registry-Auth header per the Docker
// engine docs and will be added when Bulwark grows credential management.
//
// A pull has no overall deadline beyond the caller's context. It fails
// with ErrPullStalled when the daemon sends nothing (no response headers,
// then no progress line) for the pull idle timeout.
func (c *Client) PullImage(ctx context.Context, ref string) error {
	if ref == "" {
		return errors.New("docker: PullImage requires a reference")
	}
	// The endpoint takes "fromImage" (everything before ":") and "tag"
	// separately. Anything after the LAST colon (only if it comes after
	// the last slash) is the tag — same heuristic as registry.Parse.
	fromImage, tag := splitImageTag(ref)
	q := url.Values{}
	q.Set("fromImage", fromImage)
	if tag != "" {
		q.Set("tag", tag)
	}
	idle := c.pullIdleTimeout()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	dog := newIdleWatchdog(idle, func() { cancel(ErrPullStalled) })
	defer dog.stop()
	stalled := func(err error) error {
		if errors.Is(context.Cause(ctx), ErrPullStalled) {
			return fmt.Errorf("docker: pull %s: %w for %s", ref, ErrPullStalled, idle)
		}
		return err
	}

	resp, err := c.do(ctx, "POST", "/images/create?"+q.Encode(), nil)
	if err != nil {
		return stalled(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("docker: pull %s: %s — %s", ref, resp.Status, strings.TrimSpace(string(body)))
	}
	if err := drainPullStream(idleReader{r: resp.Body, w: dog}); err != nil {
		return stalled(err)
	}
	return nil
}

func splitImageTag(ref string) (fromImage, tag string) {
	// Strip any digest part — pull-by-digest goes through fromImage with
	// the @sha256:... suffix attached, which the Docker API accepts.
	at := strings.LastIndex(ref, "@")
	if at >= 0 {
		// Pulling by digest: keep the digest in fromImage, no tag.
		return ref, ""
	}
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon > slash {
		return ref[:colon], ref[colon+1:]
	}
	return ref, "latest"
}

// drainPullStream reads newline-delimited JSON progress messages and returns
// any error reported by the engine. Non-fatal status messages are discarded.
func drainPullStream(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		var msg struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			// Engine sometimes emits non-JSON whitespace; ignore.
			continue
		}
		if msg.Error != "" {
			return fmt.Errorf("docker: pull failed: %s", msg.Error)
		}
		if msg.ErrorDetail.Message != "" {
			return fmt.Errorf("docker: pull failed: %s", msg.ErrorDetail.Message)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("docker: read pull stream: %w", err)
	}
	return nil
}

// InspectContainer returns the full container metadata required to recreate
// it with a new image. The Config, HostConfig, and NetworkSettings blocks
// are returned as json.RawMessage so callers can pass them back into
// CreateContainer without a lossy round-trip through Bulwark's structs.
func (c *Client) InspectContainer(ctx context.Context, id string) (*ContainerInspect, error) {
	if id == "" {
		return nil, errors.New("docker: InspectContainer requires an id")
	}
	ctx, cancel := context.WithTimeout(ctx, c.readTimeout())
	defer cancel()
	resp, err := c.do(ctx, "GET", "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker: inspect container %s: %s", id, resp.Status)
	}
	var raw struct {
		ID              string          `json:"Id"`
		Name            string          `json:"Name"`
		Image           string          `json:"Image"`
		Config          json.RawMessage `json:"Config"`
		HostConfig      json.RawMessage `json:"HostConfig"`
		NetworkSettings json.RawMessage `json:"NetworkSettings"`
		Mounts          json.RawMessage `json:"Mounts"`
		RestartCount    int             `json:"RestartCount"`
		State           struct {
			Running    bool   `json:"Running"`
			Restarting bool   `json:"Restarting"`
			StartedAt  string `json:"StartedAt"`
			Health     *struct {
				Status string `json:"Status"`
			} `json:"Health"`
		} `json:"State"`
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("docker: read inspect response: %w", err)
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("docker: decode inspect response: %w", err)
	}
	out := &ContainerInspect{
		ID:              raw.ID,
		Name:            raw.Name,
		Image:           raw.Image,
		Config:          raw.Config,
		HostConfig:      raw.HostConfig,
		NetworkSettings: raw.NetworkSettings,
		Mounts:          raw.Mounts,
		Running:         raw.State.Running,
		Restarting:      raw.State.Restarting,
		RestartCount:    raw.RestartCount,
		Health:          parseHealthStatus(raw.State.Health),
	}
	if t, perr := time.Parse(time.RFC3339Nano, raw.State.StartedAt); perr == nil && t.Year() > 1 {
		out.StartedAt = t
	}
	// The Config block contains an "Image" field — extract it for callers
	// that want the human-readable reference.
	out.ImageRef = imageRefFromConfig(raw.Config)
	return out, nil
}

func parseHealthStatus(h *struct {
	Status string `json:"Status"`
}) HealthStatus {
	if h == nil {
		return HealthNone
	}
	switch h.Status {
	case "starting":
		return HealthStarting
	case "healthy":
		return HealthHealthy
	case "unhealthy":
		return HealthUnhealthy
	default:
		return HealthNone
	}
}

func imageRefFromConfig(cfg json.RawMessage) string {
	var probe struct {
		Image string `json:"Image"`
	}
	if err := json.Unmarshal(cfg, &probe); err != nil {
		return ""
	}
	return probe.Image
}

// StopContainer stops the container with a per-container stop-timeout
// (seconds). Pass 0 for the engine default. 304 (already stopped) is
// treated as success.
//
// The daemon answers only once the container has exited, so the call's
// deadline is the grace period plus StopMargin: timeoutSec when given,
// else the container's own StopTimeout (read with one inspect), else the
// engine's 10s default.
func (c *Client) StopContainer(ctx context.Context, id string, timeoutSec int) error {
	ctx, cancel := context.WithTimeout(ctx, c.stopDeadline(ctx, id, timeoutSec))
	defer cancel()
	q := url.Values{}
	if timeoutSec > 0 {
		q.Set("t", strconv.Itoa(timeoutSec))
	}
	path := "/containers/" + url.PathEscape(id) + "/stop"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return c.expectNoBody(ctx, "POST", path, http.StatusNoContent, http.StatusNotModified)
}

// StartContainer starts an existing stopped container. 304 (already
// running) is treated as success.
func (c *Client) StartContainer(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, c.writeTimeout())
	defer cancel()
	return c.expectNoBody(ctx, "POST",
		"/containers/"+url.PathEscape(id)+"/start",
		http.StatusNoContent, http.StatusNotModified)
}

// RemoveContainer deletes a container. force=true allows removal of running
// containers (Docker will SIGKILL first); volumes are NOT removed (we never
// want to drop user data on rollback).
func (c *Client) RemoveContainer(ctx context.Context, id string, force bool) error {
	q := url.Values{}
	if force {
		q.Set("force", "true")
	}
	q.Set("v", "false") // never auto-remove anonymous volumes
	ctx, cancel := context.WithTimeout(ctx, c.writeTimeout())
	defer cancel()
	return c.expectNoBody(ctx, "DELETE",
		"/containers/"+url.PathEscape(id)+"?"+q.Encode(),
		http.StatusNoContent)
}

// RenameContainer renames an existing container. Used during recreate to
// preserve the old container under a "<name>-bulwark-old" handle so we can
// restore it on health failure.
func (c *Client) RenameContainer(ctx context.Context, id, newName string) error {
	q := url.Values{}
	q.Set("name", newName)
	ctx, cancel := context.WithTimeout(ctx, c.writeTimeout())
	defer cancel()
	return c.expectNoBody(ctx, "POST",
		"/containers/"+url.PathEscape(id)+"/rename?"+q.Encode(),
		http.StatusNoContent)
}

// CreateContainerConfig is the body of POST /containers/create. We expose
// it as a typed struct rather than a bare map so callers can construct it
// from an inspect output via NewCreateConfigFromInspect.
type CreateContainerConfig struct {
	// Embed the inspect's Config block directly — Docker's create endpoint
	// accepts the same fields (Image, Cmd, Env, Labels, ExposedPorts,
	// WorkingDir, etc.) at the top level.
	Config           json.RawMessage `json:"-"` // populated via NewCreateConfigFromInspect
	HostConfig       json.RawMessage `json:"HostConfig,omitempty"`
	NetworkingConfig json.RawMessage `json:"NetworkingConfig,omitempty"`
}

// NewCreateConfigFromInspect builds a create body that recreates the
// container described by insp on newImage.
//
// Docker's inspect output merges the image's defaults (Env, Cmd,
// Entrypoint, Labels, Volumes, ExposedPorts, Healthcheck, WorkingDir,
// User, StopSignal, ...) into the container's Config. Passing that Config
// back verbatim would make the old image's defaults explicit settings that
// override newImage, so the new layers would run with the old runtime
// config. oldImage must be the inspect of the image the container was
// created from (insp.Image); every Config field that still equals that
// image's default is dropped so newImage's default applies, and only
// user-set values are kept. This is the same subtraction Watchtower does
// (pkg/container GetCreateConfig). A field the user set to exactly the
// image's default is indistinguishable from the default and follows the
// new image.
//
// Volume mounts that exist only as resolved Mounts (anonymous volumes from
// an image VOLUME or a bare `-v /path`) are carried into HostConfig.Mounts
// by name, so the data in them follows the container, as Compose does when
// it recreates a service. Unlike Compose, they are carried even when
// newImage no longer declares the VOLUME: keeping data is the safe default.
//
// NetworkingConfig is rebuilt from NetworkSettings.Networks so the
// recreated container rejoins the same networks.
//
// It fails closed: a missing old image config or an undecodable block is
// an error, never a best-effort copy.
func NewCreateConfigFromInspect(insp *ContainerInspect, oldImage *ImageInspect, newImage string) (CreateContainerConfig, error) {
	if insp == nil {
		return CreateContainerConfig{}, errors.New("docker: NewCreateConfigFromInspect requires an inspect result")
	}
	if oldImage == nil {
		return CreateContainerConfig{}, errors.New("docker: NewCreateConfigFromInspect requires the old image's inspect result")
	}

	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(insp.Config, &cfg); err != nil {
		return CreateContainerConfig{}, fmt.Errorf("docker: decode Config: %w", err)
	}
	if cfg == nil {
		return CreateContainerConfig{}, errors.New("docker: container Config is empty")
	}
	var imgCfg map[string]json.RawMessage
	if len(oldImage.Config) > 0 {
		if err := json.Unmarshal(oldImage.Config, &imgCfg); err != nil {
			return CreateContainerConfig{}, fmt.Errorf("docker: decode old image Config: %w", err)
		}
	}
	// A nil imgCfg (image built with no config at all) means every
	// container field was user-set; the subtraction below is a no-op.

	var hostCfg map[string]json.RawMessage
	if len(insp.HostConfig) > 0 && string(insp.HostConfig) != "null" {
		if err := json.Unmarshal(insp.HostConfig, &hostCfg); err != nil {
			return CreateContainerConfig{}, fmt.Errorf("docker: decode HostConfig: %w", err)
		}
	}

	if err := subtractImageDefaults(cfg, imgCfg, hostCfg); err != nil {
		return CreateContainerConfig{}, err
	}
	if usesContainerNetwork(hostCfg) {
		// The engine refuses these on a container that joins another's
		// network namespace; inspect fills Hostname with the parent's id.
		for _, k := range []string{"Hostname", "Domainname", "ExposedPorts", "MacAddress"} {
			delete(cfg, k)
		}
	}
	imgBytes, err := json.Marshal(newImage)
	if err != nil {
		return CreateContainerConfig{}, fmt.Errorf("docker: encode image: %w", err)
	}
	cfg["Image"] = imgBytes

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return CreateContainerConfig{}, fmt.Errorf("docker: encode merged Config: %w", err)
	}

	hostCfgBytes, err := reattachVolumes(insp.HostConfig, insp.Mounts, hostCfg)
	if err != nil {
		return CreateContainerConfig{}, err
	}

	// Build NetworkingConfig.EndpointsConfig from NetworkSettings.Networks.
	// The shape of an Endpoints entry is the same in inspect and create —
	// we just have to wrap it under the right key.
	var ns struct {
		Networks json.RawMessage `json:"Networks"`
	}
	_ = json.Unmarshal(insp.NetworkSettings, &ns)
	var netCfg json.RawMessage
	if len(ns.Networks) > 0 && string(ns.Networks) != "null" {
		netCfg, _ = json.Marshal(map[string]json.RawMessage{
			"EndpointsConfig": ns.Networks,
		})
	}

	return CreateContainerConfig{
		Config:           cfgBytes,
		HostConfig:       hostCfgBytes,
		NetworkingConfig: netCfg,
	}, nil
}

// imageDefaultScalars are Config fields the daemon fills from the image when
// the create request leaves them empty; equal means "inherited".
// (Shell and OnBuild are never inherited, so they are always user-set.)
var imageDefaultScalars = []string{"WorkingDir", "User", "StopSignal"}

// subtractImageDefaults removes from cfg every value that equals the old
// image's default, so the daemon fills that field from the new image.
func subtractImageDefaults(cfg, img, hostCfg map[string]json.RawMessage) error {
	for _, k := range imageDefaultScalars {
		if v, ok := cfg[k]; ok && jsonEqual(v, img[k]) {
			delete(cfg, k)
		}
	}

	// Entrypoint and Cmd: the daemon only inherits the image's Cmd when
	// the create request sets no Entrypoint, so Cmd is a default only
	// when Entrypoint is (Watchtower's rule).
	switch {
	case jsonEqual(cfg["Entrypoint"], img["Entrypoint"]):
		delete(cfg, "Entrypoint")
		if jsonEqual(cfg["Cmd"], img["Cmd"]) {
			delete(cfg, "Cmd")
			// The daemon inherits ArgsEscaped together with Cmd.
			delete(cfg, "ArgsEscaped")
		}
	case jsonEqual(cfg["Entrypoint"], nil):
		// No Entrypoint although the old image has one: the user cleared
		// it (`--entrypoint ""`), and inspect reports that as null. Sending
		// null would make the daemon inherit the new image's entrypoint, so
		// send the same [""] the CLI sends to clear it again.
		cfg["Entrypoint"] = json.RawMessage(`[""]`)
	}

	if err := subtractEnv(cfg, img); err != nil {
		return err
	}
	if err := subtractLabels(cfg, img); err != nil {
		return err
	}
	if err := subtractMap(cfg, img, "Volumes", false); err != nil {
		return err
	}
	if err := subtractMap(cfg, img, "ExposedPorts", false); err != nil {
		return err
	}
	if err := reExposeBoundPorts(cfg, hostCfg); err != nil {
		return err
	}
	return subtractHealthcheck(cfg, img)
}

// subtractEnv drops "K=V" entries that appear verbatim in the image's Env.
func subtractEnv(cfg, img map[string]json.RawMessage) error {
	raw, ok := cfg["Env"]
	if !ok || string(raw) == "null" {
		return nil
	}
	var env, imgEnv []string
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("docker: decode Config.Env: %w", err)
	}
	if r, ok := img["Env"]; ok && string(r) != "null" {
		if err := json.Unmarshal(r, &imgEnv); err != nil {
			return fmt.Errorf("docker: decode image Config.Env: %w", err)
		}
	}
	inImage := make(map[string]bool, len(imgEnv))
	for _, e := range imgEnv {
		inImage[e] = true
	}
	kept := make([]string, 0, len(env))
	for _, e := range env {
		if !inImage[e] {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		delete(cfg, "Env")
		return nil
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return fmt.Errorf("docker: encode Config.Env: %w", err)
	}
	cfg["Env"] = b
	return nil
}

// subtractLabels drops labels inherited from the old image, except
// bulwark.risk: it only ever ratchets risk up, and an operator who set it to
// the same value the old image bakes must not lose it when the new image
// drops or lowers it. Keeping an image-baked one is the cautious direction.
// Other image-baked bulwark.* labels are dropped here and again by
// WithoutLabels (label trust, U10c).
func subtractLabels(cfg, img map[string]json.RawMessage) error {
	raw, hasRisk := cfg["Labels"], false
	var labels map[string]json.RawMessage
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &labels); err != nil {
			return fmt.Errorf("docker: decode Config.Labels: %w", err)
		}
	}
	keep := map[string]json.RawMessage{}
	for k, v := range labels {
		if imageMayAsk(k) {
			keep[k] = v
			hasRisk = true
		}
	}
	if err := subtractMap(cfg, img, "Labels", true); err != nil {
		return err
	}
	if !hasRisk {
		return nil
	}
	var out map[string]json.RawMessage
	if r, ok := cfg["Labels"]; ok {
		if err := json.Unmarshal(r, &out); err != nil {
			return fmt.Errorf("docker: decode Config.Labels: %w", err)
		}
	}
	if out == nil {
		out = map[string]json.RawMessage{}
	}
	for k, v := range keep {
		out[k] = v
	}
	b, err := json.Marshal(out)
	if err != nil {
		return fmt.Errorf("docker: encode Config.Labels: %w", err)
	}
	cfg["Labels"] = b
	return nil
}

// subtractMap drops keys of the object cfg[key] that the image also sets.
// With matchValue, a key is dropped only when its value is the same too
// (a label the user overrode keeps the user's value).
func subtractMap(cfg, img map[string]json.RawMessage, key string, matchValue bool) error {
	raw, ok := cfg[key]
	if !ok || string(raw) == "null" {
		return nil
	}
	var m, im map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("docker: decode Config.%s: %w", key, err)
	}
	if r, ok := img[key]; ok && string(r) != "null" {
		if err := json.Unmarshal(r, &im); err != nil {
			return fmt.Errorf("docker: decode image Config.%s: %w", key, err)
		}
	}
	for k, v := range m {
		iv, inImage := im[k]
		if inImage && (!matchValue || jsonEqual(v, iv)) {
			delete(m, k)
		}
	}
	if len(m) == 0 {
		delete(cfg, key)
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("docker: encode Config.%s: %w", key, err)
	}
	cfg[key] = b
	return nil
}

// reExposeBoundPorts keeps every published port exposed after the image's
// ExposedPorts were subtracted (Watchtower does the same).
func reExposeBoundPorts(cfg, hostCfg map[string]json.RawMessage) error {
	raw, ok := hostCfg["PortBindings"]
	if !ok || string(raw) == "null" {
		return nil
	}
	var bindings map[string]json.RawMessage
	if err := json.Unmarshal(raw, &bindings); err != nil {
		return fmt.Errorf("docker: decode HostConfig.PortBindings: %w", err)
	}
	if len(bindings) == 0 {
		return nil
	}
	exposed := map[string]json.RawMessage{}
	if r, ok := cfg["ExposedPorts"]; ok && string(r) != "null" {
		if err := json.Unmarshal(r, &exposed); err != nil {
			return fmt.Errorf("docker: decode Config.ExposedPorts: %w", err)
		}
	}
	for p := range bindings {
		if _, ok := exposed[p]; !ok {
			exposed[p] = json.RawMessage(`{}`)
		}
	}
	b, err := json.Marshal(exposed)
	if err != nil {
		return fmt.Errorf("docker: encode Config.ExposedPorts: %w", err)
	}
	cfg["ExposedPorts"] = b
	return nil
}

// subtractHealthcheck drops each Healthcheck field equal to the image's;
// the daemon merges a partial Healthcheck with the image's field by field.
func subtractHealthcheck(cfg, img map[string]json.RawMessage) error {
	raw, ok := cfg["Healthcheck"]
	if !ok || string(raw) == "null" {
		return nil
	}
	var hc, ihc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &hc); err != nil {
		return fmt.Errorf("docker: decode Config.Healthcheck: %w", err)
	}
	if r, ok := img["Healthcheck"]; ok && string(r) != "null" {
		if err := json.Unmarshal(r, &ihc); err != nil {
			return fmt.Errorf("docker: decode image Config.Healthcheck: %w", err)
		}
	}
	for k, v := range hc {
		if jsonEqual(v, ihc[k]) {
			delete(hc, k)
		}
	}
	if len(hc) == 0 {
		delete(cfg, "Healthcheck")
		return nil
	}
	b, err := json.Marshal(hc)
	if err != nil {
		return fmt.Errorf("docker: encode Config.Healthcheck: %w", err)
	}
	cfg["Healthcheck"] = b
	return nil
}

// jsonEqual compares two JSON values semantically. An absent value, JSON
// null and the type's zero value ("", 0, false, [], {}) are all treated as
// "unset", matching how the daemon decides whether to inherit a default.
func jsonEqual(a, b json.RawMessage) bool {
	var av, bv any
	if len(a) > 0 {
		if err := json.Unmarshal(a, &av); err != nil {
			return false
		}
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &bv); err != nil {
			return false
		}
	}
	if isUnsetJSON(av) && isUnsetJSON(bv) {
		return true
	}
	return reflect.DeepEqual(av, bv)
}

func isUnsetJSON(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case float64:
		return t == 0
	case bool:
		return !t
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	default:
		return false
	}
}

// carriedMount is the HostConfig.Mounts entry used to reattach a volume.
type carriedMount struct {
	Type     string `json:"Type"`
	Source   string `json:"Source"`
	Target   string `json:"Target"`
	ReadOnly bool   `json:"ReadOnly,omitempty"`
}

// resolvedVolume is a volume the container actually has mounted, from the
// inspect's top-level Mounts.
type resolvedVolume struct {
	Name   string
	Target string
	RW     bool
}

// reattachVolumes returns the HostConfig for the new container with every
// volume the old container has mounted pinned to that same volume by name.
// An anonymous volume, whether it came from an image VOLUME, a bare
// `-v /path`, a source-less `--mount type=volume,dst=/path`, or Compose's
// `volumes: [/path]` (a HostConfig.Mounts entry with no Source), is
// otherwise recreated fresh and empty, and its data is stranded in a
// dangling volume. Compose's own recreate fills those sources in from the
// old container the same way.
//
// Three cases:
//   - a Binds entry with no source ("/data") becomes "<name>:/data";
//   - a HostConfig.Mounts volume entry with no Source gets Source=<name>;
//   - a mounted volume that HostConfig does not declare at all is appended
//     to HostConfig.Mounts.
//
// Declared mounts that already name their source are left alone. A volume
// reattached by name is no longer anonymous to the daemon, so `docker rm -v`
// on the new container keeps it: that can leak a volume, never lose data.
//
// Returns orig unchanged when nothing needs reattaching. Fails closed when a
// volume or a source-less declaration cannot be matched to a named volume.
func reattachVolumes(orig, mountsRaw json.RawMessage, hostCfg map[string]json.RawMessage) (json.RawMessage, error) {
	volumes, err := resolvedVolumes(mountsRaw)
	if err != nil {
		return nil, err
	}
	byTarget := make(map[string]resolvedVolume, len(volumes))
	for _, v := range volumes {
		byTarget[v.Target] = v
	}
	lookup := func(where, target string) (string, error) {
		v, ok := byTarget[path.Clean(target)]
		if !ok {
			return "", fmt.Errorf("docker: %s at %s has no source and no mounted volume to reattach; refusing to recreate", where, target)
		}
		return v.Name, nil
	}
	if hostCfg == nil {
		hostCfg = map[string]json.RawMessage{}
	}
	changed := false
	declared := map[string]bool{}

	if raw, ok := hostCfg["Binds"]; ok && string(raw) != "null" {
		var binds []string
		if err := json.Unmarshal(raw, &binds); err != nil {
			return nil, fmt.Errorf("docker: decode HostConfig.Binds: %w", err)
		}
		for i, b := range binds {
			parts := strings.Split(b, ":")
			if len(parts) >= 2 {
				declared[path.Clean(parts[1])] = true
				continue
			}
			declared[path.Clean(b)] = true
			name, err := lookup("bind", b)
			if err != nil {
				return nil, err
			}
			binds[i] = name + ":" + b
			changed = true
		}
		if changed {
			if hostCfg["Binds"], err = json.Marshal(binds); err != nil {
				return nil, fmt.Errorf("docker: encode HostConfig.Binds: %w", err)
			}
		}
	}

	var mounts []map[string]json.RawMessage
	if raw, ok := hostCfg["Mounts"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &mounts); err != nil {
			return nil, fmt.Errorf("docker: decode HostConfig.Mounts: %w", err)
		}
	}
	mountsChanged := false
	for _, m := range mounts {
		var typ, source, target string
		for k, dst := range map[string]*string{"Type": &typ, "Source": &source, "Target": &target} {
			if raw, ok := m[k]; ok && string(raw) != "null" {
				if err := json.Unmarshal(raw, dst); err != nil {
					return nil, fmt.Errorf("docker: decode HostConfig.Mounts %s: %w", k, err)
				}
			}
		}
		declared[path.Clean(target)] = true
		if typ != "volume" || source != "" {
			continue
		}
		name, err := lookup("volume mount", target)
		if err != nil {
			return nil, err
		}
		if m["Source"], err = json.Marshal(name); err != nil {
			return nil, fmt.Errorf("docker: encode mount source: %w", err)
		}
		mountsChanged = true
	}
	for _, v := range volumes {
		if declared[v.Target] {
			continue
		}
		b, err := json.Marshal(carriedMount{Type: "volume", Source: v.Name, Target: v.Target, ReadOnly: !v.RW})
		if err != nil {
			return nil, fmt.Errorf("docker: encode carried mount: %w", err)
		}
		var m map[string]json.RawMessage
		_ = json.Unmarshal(b, &m)
		mounts = append(mounts, m)
		mountsChanged = true
	}
	if mountsChanged {
		if hostCfg["Mounts"], err = json.Marshal(mounts); err != nil {
			return nil, fmt.Errorf("docker: encode HostConfig.Mounts: %w", err)
		}
		changed = true
	}
	if !changed {
		return orig, nil
	}
	out, err := json.Marshal(hostCfg)
	if err != nil {
		return nil, fmt.Errorf("docker: encode HostConfig: %w", err)
	}
	return out, nil
}

// resolvedVolumes returns the container's mounted volumes in inspect order.
// A volume with no name cannot be reattached, so it is an error.
func resolvedVolumes(mountsRaw json.RawMessage) ([]resolvedVolume, error) {
	if len(mountsRaw) == 0 || string(mountsRaw) == "null" {
		return nil, nil
	}
	var mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	}
	if err := json.Unmarshal(mountsRaw, &mounts); err != nil {
		return nil, fmt.Errorf("docker: decode Mounts: %w", err)
	}
	var out []resolvedVolume
	for _, m := range mounts {
		if m.Type != "volume" {
			continue
		}
		if m.Name == "" {
			return nil, fmt.Errorf("docker: volume mount at %s has no name; refusing to recreate without it", m.Destination)
		}
		out = append(out, resolvedVolume{Name: m.Name, Target: path.Clean(m.Destination), RW: m.RW})
	}
	return out, nil
}

// CreateContainer creates a new container with the given name and config,
// returning the new container ID.
func (c *Client) CreateContainer(ctx context.Context, name string, cfg CreateContainerConfig) (string, error) {
	if name == "" {
		return "", errors.New("docker: CreateContainer requires a name")
	}

	// Build the body: Config fields at the top level, plus HostConfig and
	// NetworkingConfig under their own keys.
	merged := map[string]json.RawMessage{}
	if err := json.Unmarshal(cfg.Config, &merged); err != nil {
		return "", fmt.Errorf("docker: encode create Config: %w", err)
	}
	if len(cfg.HostConfig) > 0 {
		merged["HostConfig"] = cfg.HostConfig
	}
	if len(cfg.NetworkingConfig) > 0 {
		merged["NetworkingConfig"] = cfg.NetworkingConfig
	}
	body, err := json.Marshal(merged)
	if err != nil {
		return "", fmt.Errorf("docker: marshal create body: %w", err)
	}

	q := url.Values{}
	q.Set("name", name)
	ctx, cancel := context.WithTimeout(ctx, c.writeTimeout())
	defer cancel()
	resp, err := c.do(ctx, "POST", "/containers/create?"+q.Encode(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("docker: create container %s: %s — %s", name, resp.Status, strings.TrimSpace(string(errBody)))
	}
	var out struct {
		ID       string   `json:"Id"`
		Warnings []string `json:"Warnings"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("docker: decode create response: %w", err)
	}
	return out.ID, nil
}

// expectNoBody wraps the common pattern of issuing a body-less POST/DELETE
// and asserting the response status is one of `expected`. The response body
// is drained and closed. Callers bound ctx with the deadline for the
// operation.
func (c *Client) expectNoBody(ctx context.Context, method, path string, expected ...int) error {
	resp, err := c.do(ctx, method, path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	for _, want := range expected {
		if resp.StatusCode == want {
			_, _ = io.Copy(io.Discard, resp.Body)
			return nil
		}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return fmt.Errorf("docker: %s %s: %s — %s", method, path, resp.Status, strings.TrimSpace(string(body)))
}

// usesContainerNetwork reports whether HostConfig.NetworkMode joins another
// container's network namespace ("container:<id or name>").
func usesContainerNetwork(hostCfg map[string]json.RawMessage) bool {
	var mode string
	if raw, ok := hostCfg["NetworkMode"]; ok {
		_ = json.Unmarshal(raw, &mode)
	}
	return strings.HasPrefix(mode, "container:")
}
