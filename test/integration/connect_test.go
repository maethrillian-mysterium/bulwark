//go:build integration

package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// realDocker connects to the engine the way bulwark does in production:
// discovery plus API version negotiation. BULWARK_IT_DOCKER_API pins a
// different version (for example 1.44, the floor) so the recreate tests can
// be run at both ends of the supported range against one engine.
func realDocker(t *testing.T) *docker.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, ep, sv, err := docker.Connect(ctx, docker.ConnectOptions{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if v := os.Getenv("BULWARK_IT_DOCKER_API"); v != "" {
		c.APIVersion = v
	}
	t.Logf("docker: %s (%s), engine %s, daemon API %s, using %s", ep.Redacted(), ep.Source, sv.Engine, sv.APIVersion, c.APIVersion)
	return c
}

func TestConnect_RealEngineNegotiates(t *testing.T) {
	c := realDocker(t)
	if c.APIVersion == "" {
		t.Fatal("no API version negotiated")
	}
	if _, err := c.ListContainers(context.Background(), true); err != nil {
		t.Fatalf("list at API %s: %v", c.APIVersion, err)
	}
}
