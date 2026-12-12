package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ranklancer/bulwark/internal/docker"
)

// serve warns and runs on without Docker only when the daemon is
// unreachable; a broken endpoint setting fails startup (fail closed).
func TestServe_EndpointConfigErrorFailsStartup(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := cmdServeWith(
		[]string{"--listen", freePort(t), "--docker-host", "ssh://ops@192.0.2.10", "--diun-token", ""},
		&stdout, &stderr, serveDeps{},
	)
	if !errors.Is(err, docker.ErrEndpointConfig) {
		t.Fatalf("err = %v, want ErrEndpointConfig", err)
	}
}
