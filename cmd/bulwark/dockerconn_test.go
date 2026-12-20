package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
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

// A reachable daemon that is not a Docker Engine stops serve.
func TestServe_RefusedRuntimeFailsStartup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Components":[{"Name":"Podman Engine","Version":"5.2.2"}],"ApiVersion":"1.44","MinAPIVersion":"1.24"}`))
	}))
	defer srv.Close()
	var stdout, stderr bytes.Buffer
	err := cmdServeWith(
		[]string{"--listen", freePort(t), "--docker-host", srv.URL, "--diun-token", ""},
		&stdout, &stderr, serveDeps{},
	)
	if !errors.Is(err, docker.ErrUnsupportedRuntime) {
		t.Fatalf("err = %v, want ErrUnsupportedRuntime", err)
	}
}

// A config error found while talking to the daemon (a socket proxy that
// blocks /version) stops serve too.
func TestServe_ProxyForbiddenFailsStartup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	var stdout, stderr bytes.Buffer
	err := cmdServeWith(
		[]string{"--listen", freePort(t), "--docker-host", srv.URL, "--diun-token", ""},
		&stdout, &stderr, serveDeps{},
	)
	if !errors.Is(err, docker.ErrEndpointConfig) {
		t.Fatalf("err = %v, want ErrEndpointConfig", err)
	}
}
