package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/api"
	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/reconcile"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/releasenotes"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/scheduler"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// runDeps lets tests substitute every networked component for `bulwark run`.
// Mirrors serveDeps with one extension: the Notes fetcher (used by the scan
// loop, never by the HTTP server).
type runDeps struct {
	Docker    api.DockerInspector
	Registry  api.DigestResolver
	Notes     scanner.NotesFetcher
	Notifiers []notifier.Notifier
	Store     *store.Store
	Updater   *updater.Updater

	// Ctx, when non-nil, replaces signal.NotifyContext as the parent context
	// driving daemon shutdown. Tests cancel this to drive clean shutdown
	// without sending real OS signals.
	Ctx context.Context

	// Now is overrideable for deterministic dedup tests. Defaults to time.Now.
	Now func() time.Time
}

func cmdRun(args []string, stdout, stderr io.Writer) error {
	return cmdRunWith(args, stdout, stderr, runDeps{})
}

// cmdRunWith is the production daemon. It runs two long-lived workers in
// parallel — a periodic scan scheduler and the HTTP server — and waits for
// either to exit (or the parent context to be cancelled), then drains both:
// the HTTP server within a 30-second budget, and the running scan cycle,
// scheduled or API-triggered, until it returns (an update in flight
// finishes or rolls back first; see serializedScans.Drain).
//
// SIGINT and SIGTERM trigger a graceful shutdown.
func cmdRunWith(args []string, stdout, stderr io.Writer, deps runDeps) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: bulwark run [flags]

Run Bulwark as a continuously-running daemon. Combines:

  - A periodic scan loop that enumerates local containers, checks the
    registry, classifies, dispatches notifications, and records history.
  - An HTTP server hosting the DIUN-compatible webhook receiver and
    health probes (same surface as `+"`bulwark serve`"+`).

SIGINT or SIGTERM trigger a graceful shutdown.

Flags:`)
		fs.PrintDefaults()
	}

	listen := fs.String("listen", ":8080", "HTTP listen address (host:port)")
	configPath := fs.String("config", "", "path to bulwark.yaml (optional)")
	dataDir := fs.String("data-dir", os.Getenv("BULWARK_DATA_DIR"), "directory for persistent state")
	dockerHost := fs.String("docker-host", "", dockerHostFlagHelp)
	noDocker := fs.Bool("no-docker", false, "do not connect to Docker (cross-host DIUN deployments)")
	scanInterval := fs.Duration("scan-interval", 6*time.Hour, "interval between scheduled scans (0 disables periodic scanning); ignored when --cron is set")
	scanCron := fs.String("cron", "", `cron expression for the scan schedule (5 fields, e.g. "0 3 * * *"); takes precedence over --scan-interval`)
	noInitialScan := fs.Bool("no-initial-scan", false, "skip the immediate scan at startup")
	apply := fs.Bool("apply", false, "auto-apply qualifying updates: digests approved via `bulwark queue approve`, plus SAFE updates with a verified trusted signature; every candidate must clear the verify gate (on by default with --apply); BREAKING never auto-applies")
	dryRun := fs.Bool("dry-run", false, "with --apply, log what would be applied without actually pulling/recreating containers")
	healthTimeout := fs.Duration("health-timeout", 120*time.Second, "how long to wait for the recreated container to become healthy before rolling back")
	all := fs.Bool("all", false, "include stopped containers in scans")
	skipNotes := fs.Bool("no-fetch-notes", false, "skip GitHub release-notes fetch during scans")
	githubToken := fs.String("github-token", "", "GitHub PAT for higher rate limits")
	concurrency := fs.Int("concurrency", 4, "number of containers to inspect in parallel")
	diunToken := fs.String("diun-token", "", "shared secret required on DIUN webhook requests")
	dedupTTL := fs.Duration("dedup-ttl", 24*time.Hour, "minimum interval between repeat notifications for the same (container, digest)")
	verbose := fs.Bool("v", false, "verbose progress logging on stderr")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	diunTok, secErr := secretFlagFallback(fs, "diun-token", *diunToken, "BULWARK_DIUN_TOKEN")
	if secErr != nil {
		return secErr
	}
	*diunToken = diunTok
	githubTok, secErr := secretFlagFallback(fs, "github-token", *githubToken, "BULWARK_GITHUB_TOKEN")
	if secErr != nil {
		return secErr
	}
	*githubToken = githubTok
	if fs.NArg() != 0 {
		fs.Usage()
		return errors.New("run: unexpected positional arguments")
	}

	if err := checkHealthTimeoutFlag(*healthTimeout); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: levelFor(*verbose)}))

	// --- Config + classifier --------------------------------------------
	var loaded *config.Config
	// Raw flag state, captured unconditionally: ReloadConfig must resolve the
	// schedule with the same inputs as startup, with or without --config.
	schedFlags := scheduleFlags{
		cronSet: flagPassed(fs, "cron"), intervalSet: flagPassed(fs, "scan-interval"),
		cron: *scanCron, interval: *scanInterval,
	}
	cfg := classifier.DefaultConfig()
	if *configPath != "" {
		c, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		if err := notifier.ValidateShoutrrr(c); err != nil {
			return err
		}
		loaded = c
		cfg = loaded.ClassifierConfig()
		// logging.level / logging.format take effect now that the config is
		// parsed; -v still forces debug.
		logger = newLogger(stderr, loaded, *verbose)
		if !flagPassed(fs, "listen") && loaded.API.Listen != "" {
			*listen = loaded.API.Listen
		}
		if !flagPassed(fs, "docker-host") && loaded.Docker.Host != "" {
			*dockerHost = loaded.Docker.Host
		}
		if !flagPassed(fs, "diun-token") && loaded.API.DIUN.Token != "" {
			*diunToken = loaded.API.DIUN.Token
		}
		if !flagPassed(fs, "dedup-ttl") && loaded.API.DIUN.DedupTTL != "" {
			if d, err := time.ParseDuration(loaded.API.DIUN.DedupTTL); err == nil {
				*dedupTTL = d
			}
		}
	}

	// --- Persistent store (optional) ------------------------------------
	st := deps.Store
	if st == nil && *dataDir != "" {
		opened, err := store.Open(*dataDir)
		if err != nil {
			return fmt.Errorf("run: open store: %w", err)
		}
		st = opened
		defer func() { _ = st.Close() }()
	}

	// --- Docker (optional but normally required for the scan loop) ------
	var dockerClient api.DockerInspector
	switch {
	case deps.Docker != nil:
		dockerClient = deps.Docker
	case *noDocker:
		logger.Warn("run: --no-docker set; periodic scan loop will be disabled")
	default:
		dc, err := connectDocker(*dockerHost, loaded, logger)
		if err != nil {
			return fmt.Errorf("run: %w", err)
		}
		dockerClient = dc
	}

	// --- Registry + release-notes fetcher -------------------------------
	regClient := deps.Registry
	if regClient == nil {
		c := registry.New()
		if err := configureRegistryClient(c, loaded, logger); err != nil {
			return fmt.Errorf("%s: %w", "registries", err)
		}
		regClient = c
	}
	var notesFetcher scanner.NotesFetcher
	switch {
	case deps.Notes != nil:
		notesFetcher = deps.Notes
	case !*skipNotes:
		f := releasenotes.NewFetcher()
		f.GitHub.Token = *githubToken
		notesFetcher = f
	}

	// --- Notifier dispatcher --------------------------------------------
	// Two halves: yaml-defined notifiers (loaded once at startup; immutable
	// until restart) and UI-defined notifiers (mutable at runtime via the
	// dashboard + persisted to an encrypted configstore). The Registry
	// merges both, exposes a hot-swappable Dispatcher, and is reloaded on
	// SIGHUP so add/edit/delete from the UI takes effect without restart.
	notifiers := deps.Notifiers
	if notifiers == nil {
		built, err := notifier.FromConfig(loaded)
		if err != nil {
			logger.Warn("run: some notification channels failed to construct", "err", err)
		}
		notifiers = built
	}
	var configStore *configstore.Store
	if *dataDir != "" {
		cs, err := configstore.Open(*dataDir)
		if err != nil {
			logger.Warn("run: configstore unavailable — UI-driven notifier config disabled", "err", err)
		} else {
			configStore = cs
			// The dashboard's logging override lives in the configstore, which
			// only opens now; rebuild the logger from the merged config so it
			// applies (later changes still need a restart).
			logger = newLoggerWithOverrides(stderr, loaded, cs, *verbose)
			if loaded == nil {
				if sections := dashboardSections(cs.Settings()); len(sections) > 0 {
					// Before this release these were stored but ignored
					// without --config; say so now that they take effect.
					logger.Warn("run: no --config: dashboard settings apply over the built-in defaults",
						"sections", strings.Join(sections, ","))
				}
			}
		}
	}
	// Resolve the startup schedule from the file config merged with the
	// dashboard override (same as the logger above), so a restart applies the
	// dashboard schedule.check and the "needs a restart" warning is true.
	*scanCron, *scanInterval = resolveStartupSchedule(loaded, configStore, schedFlags)
	notifierRegistry, err := notifier.NewRegistry(notifiers, configStore, logger, 30*time.Second)
	if err != nil {
		return fmt.Errorf("run: build notifier registry: %w", err)
	}
	dispatcher := notifierRegistry.Dispatcher()

	// Live-events bus for the dashboard's SSE stream.
	eventBus := api.NewEventBus()

	// --- Digest mode (optional) ----------------------------------------
	// When notifications.digest.enabled is true in the YAML, non-urgent
	// events (everything except BREAKING / rolled-back / stack-skipped /
	// synthetic) are queued into a buffer and flushed on a separate
	// cron schedule. Default schedule is "0 8 * * *" — one digest at
	// 08:00 local time. Operators who don't configure digest get the
	// classic immediate-dispatch behaviour.
	var (
		digestBuf      *notifier.DigestBuffer
		digestSchedule *scheduler.CronSchedule
	)
	if loaded != nil && loaded.Notifications.Digest.Enabled {
		expr := loaded.Notifications.Digest.Schedule
		if expr == "" {
			expr = "0 8 * * *"
		}
		parsed, err := scheduler.ParseCron(expr)
		if err != nil {
			logger.Warn("run: digest disabled — invalid cron expression",
				"expr", expr, "err", err)
		} else {
			digestSchedule = parsed
			digestBuf = notifier.NewDigestBuffer()
		}
	}

	// --- Build the scan job that the scheduler will invoke periodically.
	// Important: each invocation gets a fresh scanner.Scanner so the Docker
	// listing is re-fetched every cycle (containers come and go).
	//
	// The api.DockerInspector and scanner.DockerLister interfaces have the
	// same shape; Go's structural typing lets us pass dockerClient directly
	// to the scanner without an adapter — but only if it's non-nil. With
	// --no-docker, dockerClient is nil and we skip scheduling.
	// If --apply is set we need a concrete *docker.Client (write methods).
	// Tests inject deps.Updater; production constructs one when dockerClient
	// is the real *docker.Client we built earlier.
	snapBackend, snapErr := enforceSnapshotApply(*apply, loaded, configStore, logger)
	if snapErr != nil {
		return fmt.Errorf("run: %w", snapErr)
	}
	var upd *updater.Updater
	noteImageCleanupNeedsApply(loaded, *apply, logger)
	if *apply {
		if dc, ok := dockerClient.(*docker.Client); ok {
			var err error
			upd, err = newApplyUpdater(dc, snapBackend, loaded, *dataDir, *healthTimeout, flagPassed(fs, "health-timeout"), logger)
			if err != nil {
				return fmt.Errorf("run: apply updater: %w", err)
			}
		} else if deps.Updater != nil {
			upd = deps.Updater
		} else {
			return errors.New("run: --apply requires a real Docker client (or an injected updater for tests)")
		}
		enableCrashSafety(context.Background(), upd, *dataDir, dockerLister(dockerClient), logger)
	}

	// CVE/security-urgency source (opt-in via the security block). Built
	// once; nil + no-op when disabled.
	cveSource, cveThreshold, cveErr := buildCVESource(loaded)
	if cveErr != nil {
		return fmt.Errorf("run: %w", cveErr)
	}

	// Shared metrics instance so scan/apply/verdict counters and the HTTP
	// /metrics endpoint observe the same counters.
	metrics := api.NewMetrics()
	metrics.SetAuditErrorSource(store.AuditWriteErrors)

	// Deploy-time trust gate. Built once. With --apply it is on unless the
	// config says verify.enabled: false (decision C: scan every update);
	// without a config file the built-in defaults apply. cosign is invoked as
	// an external binary. verifyExplicit keeps the DIUN reconcile hook tied to
	// an operator-enabled gate, as before.
	verifyExplicit := loaded != nil && loaded.Verify.Enabled
	// Default a copy so the --apply verify default never leaks into the
	// config the rest of the daemon reads.
	verifyCfg := config.Defaults()
	if loaded != nil {
		c := *loaded
		verifyCfg = &c
	}
	if warning, err := verifyCfg.ApplyVerifyDefaults(*apply); err != nil {
		return fmt.Errorf("run: %w", err)
	} else if warning != "" {
		logger.Warn("run: !!! " + warning)
	}
	var verifyGate *verify.Gate
	if verifyCfg.Verify.Enabled {
		// Build the signature verifier from the verify.signature config
		// (backend selection + the mandatory pinned cosign binary). A bad or
		// experimental backend is rejected here so the daemon fails closed at
		// startup rather than admitting images through a broken gate.
		sigVerifier, err := verifyCfg.SignatureVerifier()
		if err != nil {
			return fmt.Errorf("run: verify: %w", err)
		}
		provVerifier, err := verifyCfg.ProvenanceVerifier()
		if err != nil {
			return fmt.Errorf("run: verify: %w", err)
		}
		verifyGate = &verify.Gate{
			Policy:     verifyCfg.VerifyPolicy(),
			Signature:  sigVerifier,
			Provenance: provVerifier,
			Vulns:      cveSource,
		}
	}

	// Verify-before-pull (the verify-before-pull design): gate the updater's pull step on the same
	// trust engine the reconcile/admission paths use. Only wire when a gate
	// exists, so a nil *verify.Gate never becomes a non-nil Verifier interface.
	if upd != nil && verifyGate != nil {
		upd.Verify = verifyGate
	}

	var recovery *recoveryGate // set once startup recovery is wired; nil means no hold
	scanCycleJob := func(ctx context.Context, only *api.ScanFilter) error {
		if dockerClient == nil {
			return nil
		}
		// Re-read the config store first, so this cycle sees the current
		// trust-label record and any settings another process saved.
		trusted := daemonTrustedLabels(configStore, logger)
		// Build the effective config for this scan by layering the
		// UI-managed settings overrides on top of the yaml-loaded base.
		// Read from the configstore here (rather than caching the merged
		// pointer) so dashboard mutations propagate to the next cycle
		// without restart.
		effective := loaded
		effectiveClassifier := cfg
		if configStore != nil {
			effective = withDashboardSettings(loaded, configStore)
			effectiveClassifier = effective.ClassifierConfig()
		}
		// Health settings: push the merged health.* values onto the
		// long-lived Updater. serializeScans runs one cycle at a time
		// (scheduler and manual trigger alike), so this write is race-free; the
		// updater reads these fresh in its waitForHealthy helper.
		// Precedence for the timeout: explicit --health-timeout > dashboard
		// (UI) override > config file > built-in default.
		if upd != nil && effective != nil {
			if hs, err := resolveHealth(effective, *healthTimeout, flagPassed(fs, "health-timeout")); err != nil {
				logger.Warn("run: ignoring invalid health settings", "err", err)
			} else {
				hs.applyTo(upd)
			}
		}
		scn := &scanner.Scanner{
			Logger:        logger,
			Docker:        dockerClient,
			Registry:      regClient,
			Notes:         notesFetcher,
			Classifier:    classifier.New(effectiveClassifier),
			Config:        effective,
			Concurrency:   *concurrency,
			CVE:           cveSource,
			CVEThreshold:  cveThreshold,
			TrustedLabels: trusted,
			Now:           deps.Now,
		}
		if st != nil {
			scn.FirstSeen = st.FirstSeen
			scn.Versions = st
		}
		// snapshotOverrides lets the apply pipeline read per-container
		// UI overrides from the configstore. A nil configstore yields
		// a nil lookup; ComputeEffectiveSnapshot then falls back to
		// labels.
		var overrides snapshotOverrideLookup
		if configStore != nil {
			overrides = func(name string) configstore.ContainerOverride {
				o, _ := configStore.ContainerOverride(name)
				return o
			}
		}
		cycle, err := runScanCycle(ctx, scanCycleConfig{
			Scanner:            scn,
			Dispatcher:         notifierRegistry.Dispatcher(),
			Store:              st,
			DedupTTL:           *dedupTTL,
			Updater:            upd,
			Apply:              *apply,
			DryRun:             *dryRun,
			MaintenanceWindows: parseMaintenanceWindows(effective, logger),
			DigestBuffer:       digestBuf,
			Events:             eventBus,
			SnapshotOverrides:  overrides,
			Gate:               verifyGate,
			Metrics:            metrics,
			Now:                deps.Now,
			Logger:             logger,
			All:                *all,
			ApplyOnly:          applyOnlyFor(only),
			RecoveryReady:      recovery.Ready,
		})
		for i := range cycle.Results {
			if r := cycle.Results[i]; !r.Skipped && r.Err != nil {
				logger.Warn("run: container scan failed", "container", r.Container.Name, "err", r.Err)
			}
		}
		if err != nil {
			return err
		}
		// Compact summary line — useful in journalctl, painful in
		// stdout-as-prometheus-source-of-truth setups, so it's just one
		// line per cycle.
		pending, breaking, review, safe := summarize(cycle.Results)
		securityUrgent := 0
		for i := range cycle.Results {
			if a := cycle.Results[i].Assessment; a != nil && a.Security != nil && a.Security.Urgency >= types.UrgencyRecommended {
				securityUrgent++
			}
		}
		unknown, failed := 0, 0
		for _, r := range cycle.Results {
			if r.Err != nil && !r.Skipped {
				failed++
			}
			if r.DigestUnknown() {
				unknown++
			}
		}
		logger.Info("run: scan cycle complete",
			"results", len(cycle.Results),
			"unknown", unknown,
			"failed", failed,
			"pending", pending,
			"breaking", breaking,
			"review", review,
			"safe", safe,
			"silenced", cycle.DedupSilenced,
			"digest_queued", cycle.DigestQueued,
			"security_urgent", securityUrgent,
		)
		// A cycle that ran but is broken (see cycleHealthError) fails the
		// job so the dead-man ping goes to fail_url.
		return cycleHealthError(cycle, nil)
	}
	// Dead-man ping after every cycle (scheduled or triggered). Config errors
	// were already rejected by Validate; a build failure here only disables
	// the ping, loudly. The URL is never logged.
	var deadman *notifier.Deadman
	if loaded != nil && loaded.Notifications.Deadman.URL != "" {
		dm, derr := notifier.NewDeadman(loaded.Notifications.Deadman.URL, loaded.Notifications.Deadman.FailURL, logger)
		if derr != nil {
			return fmt.Errorf("run: %w", derr)
		}
		deadman = dm
		logger.Info("run: dead-man ping enabled", "fail_url", loaded.Notifications.Deadman.FailURL != "")
	}
	pinger := deadman
	if dockerClient == nil {
		pinger = nil
	}
	scans := serializeScans(withDeadman(scanCycleJob, pinger))
	scanJob := scans.Run

	// digestJob is the cron-driven flush that runs in its own scheduler
	// goroutine when digest mode is configured.
	digestJob := func(ctx context.Context) error {
		when := time.Now().UTC()
		if deps.Now != nil {
			when = deps.Now().UTC()
		}
		fr := flushDigest(ctx, digestBuf, dispatcher, st, when, logger)
		countDispatch(metrics, dispatcher, fr.Dispatch)
		return nil
	}

	// --- Wire DIUN handler ----------------------------------------------
	diun := &api.DIUNHandler{
		Classifier: classifier.New(cfg),
		Registry:   regClient,
		Docker:     dockerClient,
		Notifier:   dispatcher,
		Store:      st,
		Logger:     logger,
		Token:      *diunToken,
		HMAC:       buildDIUNHMAC(loaded),
		DedupTTL:   *dedupTTL,
		Now:        deps.Now,
	}
	// the trust engine Phase 3: wire the reconcile hook into the live DIUN handler when the
	// trust gate is active. On a matched detected update the handler resolves
	// the pinned digest, gates it (signature + provenance + vuln), and queues a
	// candidate for MANUAL promotion (an internal note). Inert when verify is disabled
	// (verifyGate nil) — no behaviour change by default.
	if verifyGate != nil && verifyExplicit && st != nil && *dataDir != "" {
		diun.Reconciler = &reconcile.Reconciler{
			Resolve: reconcileResolver{client: manifestClientFor(regClient, loaded, logger), requireIndex: true}, // body-verify + require-index (same path as CLI reconcile), not HEAD-only
			Gate:    verifyGate,
			Pins:    store.OpenPinStore(*dataDir),
			Audit:   st,
		}
	}

	// Fail closed: a reconcile-enabled webhook must be authenticated.
	if err := diun.ValidateReconcileAuth(); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	// Surface non-fatal verify advisories (e.g. the provenance block->warn degrade).
	for _, adv := range verifyCfg.VerifyWarnings() {
		logger.Warn("run: verify config advisory", "detail", adv)
	}
	auth, err := buildAuthenticator(loaded, *diunToken, logger)
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	if err := enforceAnonymousBinding(auth, *listen, loaded, logger); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	// A webhook with no token/HMAC of its own sits behind the API
	// authenticator (fail closed); an anonymous API stays bound by
	// enforceAnonymousBinding above.
	diun.Auth = auth
	// Sessions are enabled whenever the inner authenticator is anything
	// stronger than AnonymousAuth — there's nothing to protect on a
	// fully-anonymous deployment, and minting cookies in that case would
	// only confuse operators.
	var sessions *api.SessionScheme
	wrappedAuth := auth
	if _, anon := auth.(api.AnonymousAuth); !anon {
		sessions, err = api.NewSessionScheme(0)
		if err != nil {
			return fmt.Errorf("run: sessions: %w", err)
		}
		wrappedAuth = api.CookieOrInnerAuth{Inner: auth, Sessions: sessions}
	}
	// schedulerSetCron is wired below once the scheduler is constructed.
	// ReloadConfig captures it via the variable (not the value), so
	// PATCH /api/v1/config/schedule reaches the running scheduler
	// without restart. nil-safe: a daemon running without --apply or
	// without docker doesn't build a scheduler, so the variable stays
	// nil and reload is silently a no-op for the schedule section.
	var schedulerSetCron func(*scheduler.CronSchedule)
	// activeSched is the schedule the scheduler was started with; ReloadConfig
	// (called concurrently from HTTP handlers) mutates it under schedMu.
	var activeSched activeSchedule
	var schedMu sync.Mutex

	// Cache one host-detection pass for the daemon's lifetime. Probes
	// are cheap but deterministic across the run is nicer for the
	// dashboard (no flicker between requests). Operators reboot when
	// they change the underlying host class.
	hostDetect := detect.Detect()
	logger.Info("run: host detection",
		"platform", hostDetect.Platform,
		"capabilities", hostDetect.Capabilities,
		"suggested_backend", hostDetect.SuggestedBackend,
	)

	state := &api.StateHandler{
		Store:            st,
		Pins:             pinsForState(*dataDir),
		Logger:           logger,
		Auth:             wrappedAuth,
		Sessions:         sessions,
		SessionInnerAuth: auth,         // bare; cookie can't renew itself
		TriggerScan:      scans.TryRun, // POST /api/v1/scans queue-jumps the next periodic firing; skipped while a scan runs
		// POST /api/v1/scans?image=...: same cycle, apply limited to matching containers.
		TriggerScanFiltered: scans.TryRunFiltered,
		ScanRunning:         scans.Running,
		Dispatcher:          dispatcher,
		Registry:            notifierRegistry,
		LoadedConfig:        loaded,
		ConfigStore:         configStore,
		SnapshotBackend:     buildSnapshotBackend(loaded, configStore, logger),
		Events:              eventBus,
		HostDetection:       &hostDetect,
		// ReloadConfig is fired by PATCH /api/v1/config/{section}.
		// scanJob already re-reads the configstore per cycle, so
		// classification changes propagate automatically; the only
		// subsystem that needs a kick is the cron scheduler.
		PinnedSettings: pinnedSettings(schedFlags, flagPassed(fs, "health-timeout"), flagPassed(fs, "v")),
		CheckEffective: func(c *config.Config) error {
			return checkHealthWithFlag(c, *healthTimeout, flagPassed(fs, "health-timeout"))
		},
		ReloadConfig: func() {
			if schedulerSetCron == nil || configStore == nil {
				return
			}
			reloadDashboardSchedule(&schedMu, loaded, configStore, schedFlags, &activeSched, schedulerSetCron, logger)
		},
	}
	srv := api.NewServer(*listen, diun, state, api.DefaultRateLimiter(), metrics, logger)

	// --- Set up parent context (signals or injected) --------------------
	var ctx context.Context
	var stop context.CancelFunc
	if deps.Ctx != nil {
		ctx, stop = context.WithCancel(deps.Ctx)
	} else {
		ctx, stop = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
	defer stop()

	// SIGHUP triggers a reload of UI-managed notifier config (and, in
	// later phases, other UI-mutable sections of the config store).
	// Yaml-only sections require a restart by design — the SIGHUP path
	// deliberately doesn't re-read the YAML.
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				signal.Stop(hupCh)
				return
			case <-hupCh:
				if err := notifierRegistry.Reload(); err != nil {
					logger.Warn("run: notifier registry reload failed", "err", err)
				} else {
					logger.Info("run: notifier registry reloaded on SIGHUP")
				}
			}
		}
	}()

	var cronSchedule *scheduler.CronSchedule
	if *scanCron != "" {
		parsed, err := scheduler.ParseCron(*scanCron)
		if err != nil {
			return fmt.Errorf("run: invalid cron expression %q: %w", *scanCron, err)
		}
		cronSchedule = parsed
	}

	activeSched = activeSchedule{cron: *scanCron, interval: *scanInterval}
	scheduleDescr := scanInterval.String()
	if cronSchedule != nil {
		scheduleDescr = "cron " + cronSchedule.String()
	}
	logger.Info("run: ready",
		"listen", *listen,
		"docker", dockerClient != nil,
		"notifiers", len(notifiers),
		"store", st != nil,
		"schedule", scheduleDescr,
	)

	// --- Finish or undo updates a crash interrupted (U10i) ---------------
	// Before the first scan, so no update starts on a half-updated
	// container. It holds the apply lock, so it cannot touch an update a
	// `scan --apply` sharing the data directory is running.
	// Recovery that cannot run holds the apply phase (retried before each
	// one); scanning and notifying go on.
	if upd != nil && !*dryRun {
		recovery = newStartupRecoveryGate(upd, dockerLister(dockerClient), st, eventBus, notifierRegistry.Dispatcher().Dispatch, metrics, logger)
		recovery.Ready(ctx)
	}

	// --- Run scheduler + HTTP server in parallel ------------------------
	var (
		wg           sync.WaitGroup
		serverErrCh  = make(chan error, 1)
		schedulerErr error
	)

	if dockerClient != nil && (cronSchedule != nil || *scanInterval > 0) {
		// schedule.jitter delays scheduled cycles only; the API trigger runs
		// scans.TryRun directly and is never delayed.
		jitter, jerr := loaded.JitterDuration() // nil-safe: no config file means no jitter
		if jerr == nil && cronSchedule == nil && jitter > 0 && *scanInterval > 0 && jitter >= *scanInterval {
			jerr = fmt.Errorf("schedule.jitter %s must be shorter than the scan interval %s", jitter, *scanInterval)
		}
		if jerr != nil {
			return fmt.Errorf("run: %w", jerr)
		}
		warnJitterPastWindow(logger, cronSchedule, jitter, parseMaintenanceWindows(loaded, logger), time.Now())
		sch := &scheduler.Scheduler{
			Interval:       *scanInterval,
			Cron:           cronSchedule,
			RunImmediately: !*noInitialScan,
			Job:            scanJob,
			Logger:         logger,
			Name:           "run/scheduler",
			Jitter:         jitter,
		}
		// Expose SetCron to ReloadConfig so PATCH /api/v1/config/schedule
		// updates the running cron expression without restart.
		schedulerSetCron = sch.SetCron
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := sch.Run(ctx)
			// context.Canceled on shutdown isn't a real error — surface only
			// genuine failures.
			if err != nil && !errors.Is(err, context.Canceled) {
				schedulerErr = err
				stop() // bring down the server too
			}
		}()
	}

	// Digest scheduler runs only when digest mode was successfully
	// configured. Failures here downgrade to "no digest" rather than
	// taking the whole daemon down — the buffer simply accumulates
	// until restart, at which point the next config load gets another
	// shot at parsing the cron expression.
	if digestSchedule != nil && digestBuf != nil {
		dsch := &scheduler.Scheduler{
			Cron:   digestSchedule,
			Job:    digestJob,
			Logger: logger,
			Name:   "run/digest",
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := dsch.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				logger.Warn("run: digest scheduler stopped", "err", err)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if loaded != nil && !loaded.API.Enabled {
			// api.enabled=false: scan loop only, no HTTP API / dashboard.
			logger.Warn("run: api.enabled=false; HTTP API and dashboard are not served")
			<-ctx.Done()
			serverErrCh <- nil
			return
		}
		err := srv.Run(ctx, 30*time.Second)
		if err != nil {
			// The server could not run (e.g. the listen address is taken):
			// bring the daemon down rather than leave it running without
			// its API, and so the shutdown drain below can finish.
			stop()
		}
		serverErrCh <- err
	}()

	// Shutdown drains the scan cycle lock: a cycle in flight, scheduled or
	// started from the API or dashboard, is cancelled so it starts no further
	// update, and the daemon does not exit until it has returned. An update
	// already past its stop finishes or rolls back first (see Drain).
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		if scans.Running() {
			logger.Info("run: shutdown waiting for the running scan cycle; an update in flight finishes or rolls back first")
		}
		scans.Drain()
	}()

	wg.Wait()
	srvErr := <-serverErrCh

	switch {
	case srvErr != nil:
		return fmt.Errorf("run: server: %w", srvErr)
	case schedulerErr != nil:
		return fmt.Errorf("run: scheduler: %w", schedulerErr)
	}
	logger.Info("run: shutdown complete")
	_ = stdout
	return nil
}

// summarize collapses scan results into the four counters the daemon log line
// surfaces. It mirrors writeScanText's bookkeeping but without the rendering.
func summarize(results []scanner.Result) (pending, breaking, review, safe int) {
	for _, r := range results {
		if r.Skipped || r.Err != nil || !r.HasUpdate() || r.Assessment == nil {
			continue
		}
		pending++
		switch r.Assessment.Level.String() {
		case "breaking":
			breaking++
		case "review":
			review++
		case "safe":
			safe++
		}
	}
	return
}

// newLogger builds the daemon logger from logging.level / logging.format.
// An explicit -v forces debug regardless of the configured level. A nil cfg
// (no --config) yields the classic text/info logger.
func newLogger(w io.Writer, cfg *config.Config, verbose bool) *slog.Logger {
	level := slog.LevelInfo
	format := config.LogFormatText
	if cfg != nil {
		switch strings.ToLower(strings.TrimSpace(cfg.Logging.Level)) {
		case "debug":
			level = slog.LevelDebug
		case "warn", "warning":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		}
		if f := strings.ToLower(strings.TrimSpace(cfg.Logging.Format)); f != "" {
			format = f
		}
	}
	if verbose {
		level = slog.LevelDebug
	}
	opts := &slog.HandlerOptions{Level: level}
	if format == config.LogFormatJSON {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// newLoggerWithOverrides builds the daemon logger from the file config merged
// with the dashboard (configstore) logging override.
func newLoggerWithOverrides(w io.Writer, loaded *config.Config, cs *configstore.Store, verbose bool) *slog.Logger {
	base := loaded
	if base == nil {
		base = config.Defaults()
	}
	if cs != nil {
		base = base.WithUISettings(cs.Settings().ToUISettings())
	}
	return newLogger(w, base, verbose)
}

// resolveSchedule applies the schedule precedence: an explicitly passed flag
// beats the config file, and the config file beats the built-in default.
// --cron wins over everything; an explicit --scan-interval also suppresses a
// config schedule.check (the operator asked for an interval on the CLI).
// Config.Validate guarantees schedule.check and schedule.scan_interval are not
// both set, and the config schema has no built-in cron default, so a config
// default can no longer shadow an explicit scan_interval.
func resolveSchedule(cfg *config.Config, cronFlagSet, intervalFlagSet bool, cron string, interval time.Duration) (string, time.Duration) {
	if cfg == nil {
		return cron, interval
	}
	if !intervalFlagSet && cfg.Schedule.ScanInterval != "" {
		if d, err := time.ParseDuration(cfg.Schedule.ScanInterval); err == nil {
			interval = d
		}
	}
	if !cronFlagSet && !intervalFlagSet && cfg.Schedule.Check != "" {
		cron = cfg.Schedule.Check
	}
	return cron, interval
}

// resolveStartupSchedule resolves the schedule the daemon starts with from the
// raw flag state, the file config and the dashboard (configstore) override.
func resolveStartupSchedule(loaded *config.Config, cs *configstore.Store, f scheduleFlags) (string, time.Duration) {
	return resolveSchedule(withDashboardSettings(loaded, cs), f.cronSet, f.intervalSet, f.cron, f.interval)
}

// withDashboardSettings layers the dashboard (configstore) settings onto the
// file config. Without --config they layer onto the built-in defaults, the
// same base the settings API validates them against; a nil base used to
// drop them silently (schedule) or panic the first scan (classifier).
// With no configstore it returns loaded unchanged.
func withDashboardSettings(loaded *config.Config, cs *configstore.Store) *config.Config {
	if cs == nil {
		return loaded
	}
	base := loaded
	if base == nil {
		base = config.Defaults()
	}
	return base.WithUISettings(cs.Settings().ToUISettings())
}

// dashboardSections names the settings sections the dashboard overrides
// that a daemon without --config used to ignore (logging was always
// applied, by newLoggerWithOverrides).
func dashboardSections(o configstore.SettingsOverride) []string {
	var out []string
	if o.Schedule != nil {
		out = append(out, "schedule")
	}
	if o.Classification != nil {
		out = append(out, "classification")
	}
	if o.Health != nil {
		out = append(out, "health")
	}
	if o.Snapshots != nil {
		out = append(out, "snapshots")
	}
	return out
}

// scheduleFlags is the command-line schedule state captured at startup, so a
// config reload resolves precedence with the same inputs as startup.
type scheduleFlags struct {
	cronSet, intervalSet bool
	cron                 string
	interval             time.Duration
}

// activeSchedule is the schedule the running scheduler was started with.
type activeSchedule struct {
	cron     string
	interval time.Duration
}

// reloadDashboardSchedule re-resolves the schedule after a dashboard edit,
// from the config file (or the built-in defaults without one) merged with
// the configstore.
func reloadDashboardSchedule(mu *sync.Mutex, loaded *config.Config, cs *configstore.Store, f scheduleFlags, active *activeSchedule, setCron func(*scheduler.CronSchedule), logger *slog.Logger) {
	reloadSchedule(mu, func() *config.Config { return withDashboardSettings(loaded, cs) }, f, active, setCron, logger)
}

// reloadSchedule applies a dashboard/config change to the running scheduler.
// The schedule goes through resolveSchedule with the startup flag bits, and is
// only touched when the resolved result differs from what is running. The
// scheduler can swap one cron expression for another at runtime but cannot
// switch between cron and interval mode (SetCron(nil) stops the loop), so such
// a change is refused with a warning and the startup schedule is kept.
//
// mu is held across read-settings -> resolve -> SetCron so concurrent reloads
// (net/http handlers) neither race on active nor apply a stale snapshot last.
func reloadSchedule(mu *sync.Mutex, effective func() *config.Config, f scheduleFlags, active *activeSchedule, setCron func(*scheduler.CronSchedule), logger *slog.Logger) {
	mu.Lock()
	defer mu.Unlock()
	eff := effective()
	cron, interval := resolveSchedule(eff, f.cronSet, f.intervalSet, f.cron, f.interval)
	if cron == active.cron && (cron != "" || interval == active.interval) {
		return
	}
	if active.cron == "" || cron == "" {
		logger.Warn("run: schedule change needs a restart (the running scheduler cannot switch between cron and interval mode); keeping the startup schedule",
			"running_cron", active.cron, "running_interval", active.interval.String(),
			"requested_cron", cron, "requested_interval", interval.String())
		return
	}
	parsed, err := scheduler.ParseCron(cron)
	if err != nil {
		logger.Warn("run: ignoring invalid schedule.check override", "expr", cron, "err", err)
		return
	}
	setCron(parsed)
	active.cron = cron
	logger.Info("run: scheduler cron hot-reloaded", "expr", cron)
}

// healthResolved is the effective health configuration for one scan cycle.
type healthResolved struct {
	config.HealthSettings
}

// applyTo copies the resolved values onto the updater. Zero values keep the
// updater's built-in defaults.
func (h healthResolved) applyTo(u *updater.Updater) {
	if h.Timeout > 0 {
		u.HealthTimeout = h.Timeout
	}
	if h.Interval > 0 {
		u.HealthInterval = h.Interval
	}
	if h.GracePeriod > 0 {
		u.StartupGrace = h.GracePeriod
	}
	if h.Threshold > 0 {
		u.HealthThreshold = h.Threshold
	}
	if h.StabilityWindow > 0 {
		u.StabilityWindow = h.StabilityWindow
	}
}

// resolveHealth merges health settings. effective is the file config with any
// dashboard override already applied. For the timeout the order is:
// explicit --health-timeout (flagSet) > dashboard override > config file (or
// its default) > the flag's default. The config default equals the flag
// default, so a config without health.timeout never overrides a flag.
func resolveHealth(effective *config.Config, flagTimeout time.Duration, flagSet bool) (healthResolved, error) {
	out := healthResolved{HealthSettings: config.HealthSettings{Timeout: flagTimeout}}
	if effective == nil {
		return out, config.CheckHealthCombination(out.HealthSettings)
	}
	hs, err := effective.HealthSettings()
	if err != nil {
		return out, err
	}
	timeout := flagTimeout
	if hs.Timeout > 0 && !flagSet {
		timeout = hs.Timeout
	}
	hs.Timeout = timeout
	// Cross-check the FINAL values: the flag, the file and the dashboard are
	// each validated alone, but only the merged result is what runs.
	if err := config.CheckHealthCombination(hs); err != nil {
		return out, err
	}
	out.HealthSettings = hs
	return out, nil
}

// errScanRunning is returned by a manual scan trigger while a scan runs.
var errScanRunning = errors.New("a scan is already running; this trigger was skipped")

// serializedScans makes scan cycles run one at a time. The scheduler and
// POST /api/v1/scans both run the scan job; without this a manual scan
// could overlap a scheduled one and apply (or roll back) the same
// container twice, and both would write the shared updater's health
// settings.
//
// It is also what shutdown drains. A manual trigger runs its cycle on a
// goroutine the HTTP server does not wait for, so the daemon would otherwise
// exit, and cut off an update in flight, as soon as the scheduler and the
// server stop. Drain closes the gate and waits for the running cycle.
type serializedScans struct {
	sem chan struct{}
	// job runs one cycle. A non-nil only limits the apply phase to matching
	// containers (per-image API trigger); nil applies as configured.
	job func(ctx context.Context, only *api.ScanFilter) error
	// life ends when shutdown begins (Drain). Every cycle's context is
	// cancelled with it, so a cycle in flight starts no further update; an
	// update already stopping its container finishes or rolls back on the
	// updater's own detached deadline.
	life      context.Context
	endLife   context.CancelFunc
	drainOnce sync.Once
}

func serializeScans(job func(ctx context.Context, only *api.ScanFilter) error) *serializedScans {
	life, end := context.WithCancel(context.Background())
	return &serializedScans{sem: make(chan struct{}, 1), job: job, life: life, endLife: end}
}

// errShuttingDown is returned by a manual scan trigger once shutdown began.
var errShuttingDown = errors.New("bulwark is shutting down; this trigger was skipped")

// runHeld runs one cycle with the lock already held and releases it after.
// The cycle's context ends with ctx or with shutdown, whichever comes first.
func (s *serializedScans) runHeld(ctx context.Context, only *api.ScanFilter) error {
	defer func() { <-s.sem }()
	if err := s.life.Err(); err != nil {
		// Shutdown began while this caller waited for the lock.
		return errShuttingDown
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.life, cancel)()
	return s.job(ctx, only)
}

// Drain begins shutdown: running cycles are cancelled (no further update
// starts) and no new cycle may start. It returns once the running cycle,
// if any, has returned, and keeps the lock for good. It has no deadline of
// its own: an update in flight is bounded by the updater's recreate budget,
// and the container runtime's stop grace period (SIGKILL) bounds the rest;
// a kill leaves the update to startup recovery. Every call returns only
// once the drain is complete.
func (s *serializedScans) Drain() {
	s.drainOnce.Do(func() {
		s.endLife()
		s.sem <- struct{}{}
	})
}

// withDeadman pings dm after every run of job with the job's error (nil
// success: url; error: fail_url, or nothing when none is configured). A nil
// dm is a no-op wrapper.
func withDeadman(job func(context.Context, *api.ScanFilter) error, dm *notifier.Deadman) func(context.Context, *api.ScanFilter) error {
	return func(ctx context.Context, only *api.ScanFilter) error {
		err := job(ctx, only)
		dm.Ping(ctx, err) // nil-safe; bounded by notifier.DeadmanTimeout
		return err
	}
}

// applyOnlyFor adapts a per-image filter to the cycle's apply predicate; nil
// (no filter) yields nil, i.e. today's behaviour.
func applyOnlyFor(f *api.ScanFilter) func(scanner.Result) bool {
	if f == nil {
		return nil
	}
	return func(r scanner.Result) bool { return f.Matches(r.Container.Image) }
}

// Run waits for a running cycle (the scheduler), giving up when ctx ends.
func (s *serializedScans) Run(ctx context.Context) error {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("waiting for the running scan: %w", ctx.Err())
	}
	return s.runHeld(ctx, nil)
}

// Running reports whether a cycle holds the lock right now (a probe: the
// answer can be stale by the time the caller acts on it).
func (s *serializedScans) Running() bool { return len(s.sem) == cap(s.sem) }

// TryRun runs a cycle only when none is running (a manual trigger): the
// running cycle is already current, and queueing triggers behind it would
// pile up goroutines and start each scan with part of its deadline spent.
func (s *serializedScans) TryRun(ctx context.Context) error {
	if s.life.Err() != nil {
		return errShuttingDown
	}
	select {
	case s.sem <- struct{}{}:
	default:
		return errScanRunning
	}
	return s.runHeld(ctx, nil)
}

// TryRunFiltered is TryRun for a per-image trigger: the cycle scans everything
// but applies only to containers matching f. It shares the same semaphore, so
// it can never overlap a scheduled or manual cycle.
func (s *serializedScans) TryRunFiltered(ctx context.Context, f api.ScanFilter) error {
	if s.life.Err() != nil {
		return errShuttingDown
	}
	select {
	case s.sem <- struct{}{}:
	default:
		return errScanRunning
	}
	return s.runHeld(ctx, &f)
}

// checkHealthWithFlag reports whether the health settings of c still work
// with the --health-timeout flag the daemon was started with. When the flag
// pins the timeout, a dashboard interval/threshold/grace that only fits a
// longer timeout would otherwise be accepted and then dropped at every
// scan (resolveHealth fails and the previous values stay in effect).
func checkHealthWithFlag(c *config.Config, flagTimeout time.Duration, flagSet bool) error {
	if _, err := resolveHealth(c, flagTimeout, flagSet); err != nil {
		if flagSet {
			return fmt.Errorf("%w (health.timeout is pinned to %s by the --health-timeout command-line flag)", err, flagTimeout)
		}
		return err
	}
	return nil
}

// checkHealthTimeoutFlag bounds --health-timeout like health.timeout and
// bulwark.health.timeout, so an unbounded flag cannot stall the scan loop.
func checkHealthTimeoutFlag(d time.Duration) error {
	if d < config.MinHealthTimeout || d > config.MaxHealthTimeout {
		return fmt.Errorf("--health-timeout %s must be between %s and %s", d, config.MinHealthTimeout, config.MaxHealthTimeout)
	}
	return nil
}

// pinnedSettings lists the dashboard-editable settings an explicit CLI flag
// overrides, so the API can warn that a dashboard edit has no effect while the
// flag is present. Flags beat the dashboard, which beats the config file.
func pinnedSettings(f scheduleFlags, healthTimeoutSet, verboseSet bool) []api.PinnedSetting {
	var out []api.PinnedSetting
	switch {
	case f.cronSet:
		out = append(out, api.PinnedSetting{Field: "schedule.check", Flag: "--cron"})
	case f.intervalSet:
		out = append(out, api.PinnedSetting{Field: "schedule.check", Flag: "--scan-interval"})
	}
	if healthTimeoutSet {
		out = append(out, api.PinnedSetting{Field: "health.timeout", Flag: "--health-timeout"})
	}
	if verboseSet {
		out = append(out, api.PinnedSetting{Field: "logging.level", Flag: "-v"})
	}
	return out
}

// warnJitterPastWindow logs a startup WARN (never an error) when a cron fire
// inside a maintenance window plus schedule.jitter can land after that
// window's end: the window is checked after the jitter delay, so such a cycle
// does not apply. Fire the cron at the window start.
func warnJitterPastWindow(logger *slog.Logger, cron *scheduler.CronSchedule, jitter time.Duration, windows []scheduler.Window, from time.Time) {
	if logger == nil {
		return
	}
	esc := scheduler.JitterEscapes(cron, windows, jitter, from)
	if len(esc) == 0 {
		return
	}
	logger.Warn("run: schedule.jitter can push a cron-fired cycle past its maintenance window, so it would not apply; fire the cron at the window start",
		"cron", cron.String(), "jitter", jitter.String(), "affected_fires_next_7d", len(esc), "first", esc[0].Format(time.RFC3339))
}
