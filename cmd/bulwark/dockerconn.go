package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// dockerHostFlagHelp is the shared help text for --docker-host.
const dockerHostFlagHelp = "Docker endpoint: a socket path, unix://, tcp:// or https:// (default: docker.host, then DOCKER_HOST, then the docker CLI's current context, then /var/run/docker.sock)"

// dockerConnectTimeout bounds discovery plus API version negotiation at
// startup.
const dockerConnectTimeout = 10 * time.Second

// connectDocker finds the Docker endpoint the way the docker CLI does,
// applies docker.tls, negotiates the API version and refuses a runtime
// bulwark does not support. host is the --docker-host flag (already
// defaulted from docker.host by the caller).
func connectDocker(host string, loaded *config.Config, logger *slog.Logger) (*docker.Client, error) {
	opts := docker.ConnectOptions{Host: host}
	if loaded != nil && loaded.Docker.TLS.Enabled {
		opts.TLS = &docker.TLSFiles{
			CA:   loaded.Docker.TLS.CA,
			Cert: loaded.Docker.TLS.Cert,
			Key:  loaded.Docker.TLS.Key,
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dockerConnectTimeout)
	defer cancel()
	dc, ep, sv, err := docker.Connect(ctx, opts)
	if err != nil {
		return nil, err
	}
	logger.Info("docker: connected",
		"endpoint", ep.Redacted(), "source", ep.Source, "tls", ep.TLS != nil,
		"engine", sv.Engine, "daemon_api", sv.APIVersion, "api", dc.APIVersion)
	return dc, nil
}
