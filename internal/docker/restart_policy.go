package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// RestartPolicy is a container's HostConfig.RestartPolicy.
type RestartPolicy struct {
	Name              string `json:"Name"`
	MaximumRetryCount int    `json:"MaximumRetryCount"`
}

// RestartPolicyNone is the "no" policy: the daemon never starts the
// container by itself, not even when the daemon or the host restarts.
var RestartPolicyNone = RestartPolicy{Name: "no"}

// IsNone reports whether the daemon would leave the container alone after a
// daemon restart. An empty name is the engine's default, which is "no".
func (p RestartPolicy) IsNone() bool {
	return p.Name == "" || p.Name == "no"
}

// RestartPolicy returns the container's HostConfig.RestartPolicy. A missing
// or unparsable block reads as the engine default ("no").
func (c *ContainerInspect) RestartPolicy() RestartPolicy {
	if c == nil || len(c.HostConfig) == 0 {
		return RestartPolicy{}
	}
	var hc struct {
		RestartPolicy RestartPolicy `json:"RestartPolicy"`
	}
	if err := json.Unmarshal(c.HostConfig, &hc); err != nil {
		return RestartPolicy{}
	}
	return hc.RestartPolicy
}

// UpdateRestartPolicy changes a container's restart policy in place
// (POST /containers/{id}/update). It works on stopped containers. The
// updater uses it to stop the daemon from starting a preserved old
// container behind its back: Docker starts a container with policy "always"
// on daemon or host restart even when it was stopped by hand, which would
// put it next to its replacement on the same data.
func (c *Client) UpdateRestartPolicy(ctx context.Context, id string, p RestartPolicy) error {
	if id == "" {
		return errors.New("docker: UpdateRestartPolicy requires an id")
	}
	if p.Name == "" {
		p.Name = "no"
	}
	body, err := json.Marshal(struct {
		RestartPolicy RestartPolicy `json:"RestartPolicy"`
	}{p})
	if err != nil {
		return fmt.Errorf("docker: marshal update body: %w", err)
	}
	path := "/containers/" + url.PathEscape(id) + "/update"
	resp, err := c.do(ctx, "POST", path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("docker: POST %s: %s — %s", path, resp.Status, strings.TrimSpace(string(errBody)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}
