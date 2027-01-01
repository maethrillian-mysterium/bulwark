package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/mcp"
	"github.com/maethrillian-mysterium/bulwark/internal/mcpsource"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/releasenotes"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
)

const (
	mcpTokenEnv = "BULWARK_MCP_TOKEN" // #nosec G101 -- the variable's name, not a credential

	mcpMinInterval = 5 * time.Minute
	mcpScanTimeout = 10 * time.Minute
	// mcpScanWait stays under the 60s most MCP clients allow one call.
	mcpScanWait = 45 * time.Second
)

// mcpDeps lets tests replace the network-touching parts.
type mcpDeps struct {
	Registry scanner.DigestResolver
	Ctx      context.Context // replaces signal handling when non-nil
}

// cmdMCP implements `bulwark mcp`, the read-only MCP server for AI agents. It
// is a process of its own, not part of the daemon, so it can be given less
// than the daemon has: a read-only data mount, a socket proxy that allows only
// GET, and a token that opens nothing else.
func cmdMCP(args []string, stdout, stderr io.Writer) error {
	return cmdMCPWith(args, stderr, mcpDeps{})
}

func cmdMCPWith(args []string, stderr io.Writer, deps mcpDeps) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: bulwark mcp --data-dir DIR [flags]

Serve bulwark's records to AI agents over the Model Context Protocol, at
/mcp. Agents can list containers and pending updates, explain a verdict, read
scan history and the audit log, and dry-run a scan. They cannot approve, pin,
apply or override anything: those functions are not part of this server.

The bearer token comes from BULWARK_MCP_TOKEN or BULWARK_MCP_TOKEN_FILE (at
least 32 characters, e.g. "openssl rand -hex 32"). It must differ from the
API token, which can approve updates. See docs/mcp.md.

Flags:`)
		fs.PrintDefaults()
	}
	listen := fs.String("listen", "127.0.0.1:8090", "HTTP listen address (host:port)")
	configPath := fs.String("config", "", "path to the daemon's bulwark.yaml, so that a dry run classifies as the daemon does")
	dataDir := fs.String("data-dir", os.Getenv("BULWARK_DATA_DIR"), "the daemon's data directory (may be mounted read-only)")
	dockerHost := fs.String("docker-host", "", dockerHostFlagHelp)
	noDocker := fs.Bool("no-docker", false, "do not connect to Docker; the dry-run tool is not offered")
	interval := fs.Duration("dry-run-interval", time.Hour, "minimum time between dry-run scans (at least 5m); they ask the same registries as the daemon's scans")
	fetchNotes := fs.Bool("fetch-notes", false, "read GitHub release notes in a dry run; without a token this spends the hourly GitHub quota the daemon shares")
	verbose := fs.Bool("v", false, "verbose progress logging on stderr")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return errors.New("mcp: unexpected positional arguments")
	}
	if *dataDir == "" {
		return errors.New("mcp: --data-dir (or BULWARK_DATA_DIR) is required")
	}
	if *interval < mcpMinInterval {
		return fmt.Errorf("mcp: --dry-run-interval must be at least %s", mcpMinInterval)
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: levelFor(*verbose)}))

	var loaded *config.Config
	if *configPath != "" {
		c, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		loaded = c
		logger = newLogger(stderr, loaded, *verbose)
		if !flagPassed(fs, "docker-host") && loaded.Docker.Host != "" {
			*dockerHost = loaded.Docker.Host
		}
	}
	token, err := mcpToken(loaded)
	if err != nil {
		return err
	}
	st, err := store.OpenReadOnly(*dataDir)
	if err != nil {
		return fmt.Errorf("mcp: %w", err)
	}

	records := mcpsource.Records{Store: st}
	var src mcp.Source = records
	if !*noDocker {
		dryRun, err := mcpScan(mcpScanConfig{
			dataDir: *dataDir, dockerHost: *dockerHost, loaded: loaded, store: st,
			fetchNotes: *fetchNotes, registry: deps.Registry, logger: logger,
		})
		if err != nil {
			return fmt.Errorf("mcp: %w (use --no-docker to run without the dry-run tool)", err)
		}
		limits := []string{"signature and provenance gate", "blocking vulnerability scan", "snapshots, maintenance windows and whether automatic apply is on"}
		limits = append(limits, "version labels the daemon has not read yet (such an update shows as review; the daemon may rate it lower or, with a stricter patch policy, higher)")
		if !*fetchNotes {
			limits = append(limits, "release notes (the daemon reads them and may rate the update riskier)")
		}
		src = &mcpsource.Live{
			Records: records, Run: dryRun, Interval: *interval,
			Timeout: mcpScanTimeout, Wait: mcpScanWait, Limits: limits, Logger: logger,
		}
	}
	handler, err := mcp.New(src, mcp.Options{Token: token, Version: version, Logger: logger})
	if err != nil {
		return err
	}
	// Room for a client that connects and calls every tool in one go; the
	// API's default budget of 10 at once is not enough for that.
	limiter := &api.RateLimiter{Capacity: 30, RefillEvery: 500 * time.Millisecond}
	srv := &api.Server{Logger: logger, HTTPServer: &http.Server{
		Addr:              *listen,
		Handler:           limiter.Middleware(handler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      mcpScanWait + 30*time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}}

	ctx, stop := deps.Ctx, func() {}
	if ctx == nil {
		ctx, stop = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
	defer stop()
	if !isLoopbackListen(*listen) {
		logger.Warn("mcp: listening beyond loopback without TLS; put a TLS reverse proxy in front unless the network is private", "listen", *listen)
	}
	logger.Info("mcp: ready", "addr", *listen, "path", mcp.Path, "dry_run", !*noDocker)
	// Shutdown counts a connection that never sent a request as idle only
	// after 5s, so allow more than that, and less than Docker's 10s.
	if err := srv.Run(ctx, 8*time.Second); err != nil {
		return fmt.Errorf("mcp: %w", err)
	}
	return nil
}

// mcpToken reads the MCP bearer token and refuses one that also opens the
// API: whoever holds an API token can approve updates, which is what the MCP
// server exists to prevent.
func mcpToken(loaded *config.Config) (string, error) {
	token, err := config.SecretEnv(mcpTokenEnv)
	if err != nil {
		return "", fmt.Errorf("mcp: %w", err)
	}
	if token == "" {
		return "", fmt.Errorf("mcp: set %s or %s_FILE to a token of at least %d characters", mcpTokenEnv, mcpTokenEnv, mcp.MinTokenLen)
	}
	if len(token) < mcp.MinTokenLen {
		return "", fmt.Errorf("mcp: %s is shorter than %d characters", mcpTokenEnv, mcp.MinTokenLen)
	}
	var others []string
	if loaded != nil {
		others = append(others, loaded.API.Auth.Token, loaded.API.DIUN.Token)
	}
	for _, name := range []string{"BULWARK_API_TOKEN", "BULWARK_DIUN_TOKEN"} {
		v, err := config.SecretEnv(name)
		if err != nil {
			return "", fmt.Errorf("mcp: %w", err)
		}
		others = append(others, v)
	}
	for _, o := range others {
		if o != "" && subtle.ConstantTimeCompare([]byte(o), []byte(token)) == 1 {
			return "", fmt.Errorf("mcp: %s must not be the API or DIUN token: that token can approve updates. Generate a separate one", mcpTokenEnv)
		}
	}
	return token, nil
}

type mcpScanConfig struct {
	dataDir, dockerHost string
	loaded              *config.Config
	store               *store.ReadOnly
	fetchNotes          bool
	registry            scanner.DigestResolver // tests
	logger              *slog.Logger
}

// mcpScan builds the dry-run scan: the daemon's scanner with every dependency
// that could write replaced by one that cannot. The Docker client refuses any
// request but GET and HEAD, and the image cooldown looks first-seen times up
// without recording them.
func mcpScan(c mcpScanConfig) (mcpsource.ScanFunc, error) {
	dc, err := connectDocker(c.dockerHost, c.loaded, c.logger)
	if err != nil {
		return nil, err
	}
	engine := dc.ReadOnly() // the only use of dc
	reg := c.registry
	if reg == nil {
		rc := registry.New()
		if err := configureRegistryClient(rc, c.loaded, c.logger); err != nil {
			return nil, fmt.Errorf("registries: %w", err)
		}
		reg = noVersionReads{rc}
	}
	cveSource, cveThreshold, err := buildCVESource(c.loaded)
	if err != nil {
		return nil, err
	}
	var notes scanner.NotesFetcher
	if c.fetchNotes {
		f := releasenotes.NewFetcher()
		if f.GitHub.Token, err = config.SecretEnv("BULWARK_GITHUB_TOKEN"); err != nil {
			return nil, err
		}
		notes = f
	}
	return func(ctx context.Context) ([]scanner.Result, error) {
		// Read the dashboard's settings and the trust-label record afresh, as
		// the daemon does each cycle.
		effective, trusted, err := mcpEffectiveConfig(c.dataDir, c.loaded)
		if err != nil {
			return nil, err
		}
		policy := classifier.DefaultConfig()
		if effective != nil {
			policy = effective.ClassifierConfig()
		}
		s := &scanner.Scanner{
			Logger: c.logger, Docker: engine, Registry: reg, Notes: notes,
			Classifier: classifier.New(policy), Config: effective,
			CVE: cveSource, CVEThreshold: cveThreshold,
			TrustedLabels: trusted, FirstSeen: c.store.LookupFirstSeen,
			Versions: rememberedVersions{c.store},
		}
		return s.Scan(ctx, false)
	}, nil
}

// noVersionReads is a registry client that only sends the checks that find
// updates. Reading a new image's version label counts as a pull on Docker Hub,
// and this process cannot see what the daemon has spent: where no limit is
// reported, the two together could use all of it and stop the daemon's scans.
// A version the daemon has not read yet leaves the update at REVIEW.
type noVersionReads struct{ *registry.Client }

func (noVersionReads) ImageVersion(context.Context, registry.Reference, string) (string, error) {
	return "", errors.New("a dry run leaves that to the daemon, to save the registry's pull limit")
}

// rememberedVersions is the daemon's cache of version labels, never added to.
type rememberedVersions struct{ *store.ReadOnly }

func (rememberedVersions) SaveImageVersions(map[string]string, time.Time) error { return nil }

// mcpEffectiveConfig layers the dashboard's settings on loaded, like
// withDashboardSettings, through a config store view that cannot write.
func mcpEffectiveConfig(dataDir string, loaded *config.Config) (*config.Config, func(string) map[string]string, error) {
	cs, err := configstore.OpenReadOnly(dataDir)
	if errors.Is(err, configstore.ErrNoStore) {
		return loaded, nil, nil // no records: trust labels are ignored and their containers held
	}
	if err != nil {
		return nil, nil, err
	}
	base := loaded
	if base == nil {
		base = config.Defaults()
	}
	return base.WithUISettings(cs.Settings().ToUISettings()), cs.TrustedLabels, nil
}
