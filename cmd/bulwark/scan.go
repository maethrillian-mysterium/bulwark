package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/notifier"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/releasenotes"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/updater"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// scanDeps lets tests substitute the network-touching components. Production
// leaves all fields nil and cmdScan constructs real clients.
type scanDeps struct {
	Docker       scanner.DockerLister
	Registry     scanner.DigestResolver
	Notes        scanner.NotesFetcher
	Notifiers    []notifier.Notifier    // overrides FromConfig when non-nil
	Store        *store.Store           // overrides --data-dir when non-nil
	Updater      *updater.Updater       // overrides Updater construction when --apply is set
	Gate         *verify.Gate           // with Updater: the deploy-time gate (tests); production builds it via attachVerifyGate
	DigestBuffer *notifier.DigestBuffer // optional digest buffer for tests; production wiring happens in `bulwark run`
	Now          func() time.Time       // for deterministic dedup tests; defaults to time.Now
	// TrustedLabels overrides the trust-label record read from the config
	// store in --data-dir (tests). nil = read the store.
	TrustedLabels func(name string) map[string]string
}

// cmdScan implements `bulwark scan`. It enumerates the containers on the
// local Docker daemon, asks the registry whether the pinned tag's digest has
// moved, fetches release notes when a change is detected, and prints the
// classifier's verdict per container.
func cmdScan(args []string, stdout, stderr io.Writer) error {
	return cmdScanWith(args, stdout, stderr, scanDeps{})
}

func cmdScanWith(args []string, stdout, stderr io.Writer, deps scanDeps) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: bulwark scan [flags]

Enumerates the local Docker daemon's containers, resolves each pinned tag's
current digest in the registry, and classifies the resulting update (if any).

Flags:`)
		fs.PrintDefaults()
	}

	dockerHost := fs.String("docker-host", "", dockerHostFlagHelp)
	configPath := fs.String("config", "", "path to bulwark.yaml (optional)")
	all := fs.Bool("all", false, "include stopped containers")
	jsonOut := fs.Bool("json", false, "emit JSON instead of human-readable text")
	skipNotes := fs.Bool("no-fetch-notes", false, "skip GitHub release-notes fetch")
	githubToken := fs.String("github-token", "", "GitHub PAT for higher rate limits")
	concurrency := fs.Int("concurrency", 4, "number of containers to inspect in parallel")
	noColor := fs.Bool("no-color", false, "disable ANSI colour codes in text output")
	notify := fs.Bool("notify", false, "after scanning, dispatch notifications to channels enabled in config")
	apply := fs.Bool("apply", false, "auto-apply qualifying updates: digests approved via `bulwark queue approve`, plus SAFE updates with a verified trusted signature. Every candidate must clear the verify gate (on by default with --apply). BREAKING never auto-applies.")
	dryRun := fs.Bool("dry-run", false, "with --apply, log what would be applied without actually pulling/recreating containers")
	healthTimeout := fs.Duration("health-timeout", 120*time.Second, "how long to wait for the recreated container to become healthy before rolling back")
	dataDir := fs.String("data-dir", os.Getenv("BULWARK_DATA_DIR"), "directory for persistent state (notification dedup, scan history)")
	dedupTTL := fs.Duration("dedup-ttl", 24*time.Hour, "minimum interval between repeat notifications for the same (container, digest) pair")
	verbose := fs.Bool("v", false, "verbose progress logging on stderr")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	githubTok, secErr := secretFlagFallback(fs, "github-token", *githubToken, "BULWARK_GITHUB_TOKEN")
	if secErr != nil {
		return secErr
	}
	*githubToken = githubTok
	if fs.NArg() != 0 {
		fs.Usage()
		return errors.New("scan: unexpected positional arguments")
	}

	if err := checkHealthTimeoutFlag(*healthTimeout); err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: levelFor(*verbose)}))

	// --- Wire up the classifier from config ----------------------------------
	var loaded *config.Config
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
		logger = newLogger(stderr, loaded, *verbose)
		if !flagPassed(fs, "docker-host") && loaded.Docker.Host != "" {
			*dockerHost = loaded.Docker.Host
		}
	}

	// --- Wire up dependencies ------------------------------------------------
	dockerClient := deps.Docker
	if dockerClient == nil {
		// Fail fast with a clean error message if the daemon is unreachable,
		// unsupported, or speaks too old an API.
		dc, err := connectDocker(*dockerHost, loaded, logger)
		if err != nil {
			return err
		}
		dockerClient = dc
	}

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

	// --- Wire up the persistent store (optional) ----------------------------
	now := time.Now
	if deps.Now != nil {
		now = deps.Now
	}
	st := deps.Store
	if st == nil && *dataDir != "" {
		opened, err := store.Open(*dataDir)
		if err != nil {
			return fmt.Errorf("scan: open store: %w", err)
		}
		st = opened
		defer func() { _ = st.Close() }()
	}

	cveSource, cveThreshold, cveErr := buildCVESource(loaded)
	if cveErr != nil {
		return fmt.Errorf("scan: %w", cveErr)
	}
	trusted := deps.TrustedLabels
	if trusted == nil {
		trusted = trustedLabelLookup(*dataDir, logger)
	}
	scn := &scanner.Scanner{
		Logger:        logger,
		Docker:        dockerClient,
		Registry:      regClient,
		Notes:         notesFetcher,
		Classifier:    classifier.New(cfg),
		Config:        loaded,
		Concurrency:   *concurrency,
		CVE:           cveSource,
		CVEThreshold:  cveThreshold,
		TrustedLabels: trusted,
		Now:           now,
	}
	if st != nil {
		scn.FirstSeen = st.FirstSeen
		scn.Versions = st
	}

	var dispatcher *notifier.Dispatcher
	if *notify {
		notifiers := deps.Notifiers
		if notifiers == nil {
			built, err := notifier.FromConfig(loaded)
			if err != nil {
				// Per FromConfig's contract, partial successes are returned
				// alongside the error — log and proceed with what we got.
				logger.Warn("some notification channels failed to construct", "err", err)
			}
			notifiers = built
		}
		if len(notifiers) == 0 {
			logger.Warn("--notify requested but no notification channels are configured")
		} else {
			dispatcher = notifier.NewDispatcher(notifiers, logger, 30*time.Second)
		}
	}

	var upd *updater.Updater
	var verifyGate *verify.Gate
	var recovery *recoveryGate // nil without a data dir or with --dry-run: no hold
	noteImageCleanupNeedsApply(loaded, *apply, logger)
	if *apply {
		// scan.go's one-shot CLI doesn't have a daemon-owned configstore;
		// pass nil so only yaml is consulted. Enforced before the client
		// branch so every --apply path (injected updater included) fails
		// closed on a broken or missing snapshot backend.
		snapBackend, snapErr := enforceSnapshotApply(true, loaded, nil, logger)
		if snapErr != nil {
			return fmt.Errorf("scan: %w", snapErr)
		}
		// dockerClient is api.DockerInspector / scanner.DockerLister — for
		// apply we also need the write methods, which only the concrete
		// *docker.Client provides. Production paths construct a real client
		// when --apply is set; tests inject one via deps.
		if dc, ok := dockerClient.(*docker.Client); ok {
			var err error
			upd, err = newApplyUpdater(dc, snapBackend, loaded, *dataDir, *healthTimeout, flagPassed(fs, "health-timeout"), logger)
			if err != nil {
				return fmt.Errorf("scan: apply updater: %w", err)
			}
		} else if deps.Updater != nil {
			upd = deps.Updater
		} else {
			return errors.New("scan: --apply requires a real Docker client; pass --docker-host or run inside a container with the socket mounted")
		}
		// verify-before-pull (the verify-before-pull design): --apply must
		// respect the same trust gate the daemon uses; without this, scan
		// --apply would silently pull unverified images. The same gate is
		// the deploy-time check of the apply phase, as in `bulwark run`: a
		// block holds the container (and its compose stack) before anything
		// is pulled, and dry-run previews the verdict.
		// A test that injects its updater may inject the gate with it.
		if deps.Updater != nil && upd == deps.Updater && deps.Gate != nil {
			verifyGate = deps.Gate
		} else {
			g, err := attachVerifyGate(upd, loaded, logger)
			if err != nil {
				return fmt.Errorf("scan: verify: %w", err)
			}
			verifyGate = g
		}
		enableCrashSafety(context.Background(), upd, *dataDir, dockerLister(dockerClient), logger)
		// Recover only with a data directory: its lock is what keeps this
		// one-shot run off an update the daemon is running.
		if *dataDir != "" && !*dryRun {
			recovery = newStartupRecoveryGate(upd, dockerLister(dockerClient), st, nil, dispatcher.Dispatch, nil, logger)
			recovery.Ready(context.Background())
		}
	}

	logger.Info("starting scan", "all", *all, "concurrency", *concurrency, "store", st != nil, "apply", *apply, "dry_run", *dryRun)
	cycle, err := runScanCycle(context.Background(), scanCycleConfig{
		Scanner:            scn,
		Dispatcher:         dispatcher,
		Store:              st,
		DedupTTL:           *dedupTTL,
		Updater:            upd,
		Apply:              *apply,
		DryRun:             *dryRun,
		Gate:               verifyGate,
		MaintenanceWindows: parseMaintenanceWindows(loaded, logger),
		DigestBuffer:       deps.DigestBuffer,
		Now:                now,
		Logger:             logger,
		All:                *all,
		RecoveryReady:      recovery.Ready,
	})
	if err != nil {
		return err
	}
	results := cycle.Results
	dispatchResults := cycle.Dispatch
	dedupSilenced := cycle.DedupSilenced
	approvalSilenced := cycle.ApprovalSilenced

	if *jsonOut {
		return writeScanJSON(stdout, results, dispatchResults)
	}
	if err := writeScanText(stdout, results, !*noColor && isLikelyTTY(stdout)); err != nil {
		return err
	}
	if len(dispatchResults) > 0 || dedupSilenced > 0 || approvalSilenced > 0 {
		writeDispatchSummary(stdout, dispatchResults, dedupSilenced, approvalSilenced)
	}
	return nil
}

// filterByDedup removes events the store says we've already notified about
// (within the TTL). It returns the kept events and the count of silenced ones.
// A nil store is the no-op (dedup disabled). dryRun says this cycle's applies
// were simulated.
func filterByDedup(st *store.Store, events []notifier.Event, dryRun bool, now time.Time, ttl time.Duration, logger *slog.Logger) ([]notifier.Event, int) {
	if st == nil || ttl <= 0 {
		return events, 0
	}
	kept := make([]notifier.Event, 0, len(events))
	silenced := 0
	for _, e := range events {
		// Rollbacks and apply failures are outage events and bypass dedup
		// entirely: an earlier "update available" for the same digest must
		// never silence them. A trust-gate block is a steady state, so it is
		// deduped under its own key (see dedupKeyWithLegacy): the first block
		// is always delivered, repeats at most once per TTL.
		if e.IsFailure() && e.Action != types.ActionBlocked {
			kept = append(kept, e)
			continue
		}
		// A completed apply happens once, and the "update available" for its
		// digest was usually sent before the operator approved it. A dry run
		// repeats every cycle, so it is deduped like a pending update.
		if e.Action == types.ActionAutoUpdated && !dryRun {
			kept = append(kept, e)
			continue
		}
		key, legacy := dedupKeyWithLegacy(e)
		ok, err := st.ShouldNotifyOrLegacy(key, legacy, e.Risk, now, ttl)
		if err != nil {
			// Fail open — better to over-notify than to suppress on a store
			// failure. Log and proceed.
			logger.Warn("dedup lookup failed; sending event anyway", "container", e.Container, "err", err)
			kept = append(kept, e)
			continue
		}
		if !ok {
			// Already sent, but a channel may have missed it: retry it there.
			missed, err := st.UndeliveredChannels(key, legacy)
			if err != nil || len(missed) == 0 {
				silenced++
				continue
			}
			e.OnlyChannels = missed
		}
		kept = append(kept, e)
	}
	return kept, silenced
}

// snapshotCLIRunner is the command runner handed to the CLI-based
// snapshot backends (zfs, btrfs, restic). nil selects the real ExecRunner;
// tests inject a snapshot.FakeRunner to control tool availability.
//
// This is a package-level test seam: tests that swap it must not use
// t.Parallel.
var snapshotCLIRunner snapshot.Runner

// snapshotProbeTimeout bounds each startup availability probe so a hung
// tool or an unreachable Proxmox API cannot stall startup.
const snapshotProbeTimeout = 15 * time.Second

// implementedSnapshotBackends lists the names buildSnapshotBackendStrict
// can construct. Keep in step with its switch and the guard's error text.
const implementedSnapshotBackends = "zfs, btrfs, restic, proxmox"

// buildSnapshotBackendStrict reads the snapshots.backend field and returns
// the matching backend. It returns (nil, nil) only when snapshots are
// disabled ("" or "none") or cfg is nil. Every other outcome that does not
// yield a usable backend is an error: unknown or unimplemented names (lvm,
// volume, ...), restic without repository/password_file, a misconfigured
// proxmox, or a backend whose tooling is not available on this host. The
// --apply paths use it to fail closed.
//
// When cs is non-nil, snapshot fields from the encrypted configstore
// (the dashboard's Snapshots editor) merge on top of the yaml-loaded
// base. This is how the UI-editable Proxmox token reaches the
// backend without ever appearing in bulwark.yaml.
func buildSnapshotBackendStrict(loaded *config.Config, cs *configstore.Store, logger *slog.Logger) (snapshot.Backend, error) {
	loaded = withDashboardSettings(loaded, cs)
	if loaded == nil {
		return nil, nil
	}
	name := strings.ToLower(strings.TrimSpace(loaded.Snapshots.Backend))
	var b snapshot.Backend
	switch name {
	case "", "none":
		return nil, nil
	case "zfs":
		b = snapshot.NewZFS(snapshotCLIRunner)
	case "btrfs":
		b = snapshot.NewBtrfs(snapshotCLIRunner)
	case "restic":
		// Restic needs repo + password-file from YAML; the generic
		// snapshot.New factory only takes a name.
		repo := loaded.Snapshots.Restic.Repository
		pw := loaded.Snapshots.Restic.PasswordFile
		if repo == "" || pw == "" {
			return nil, errors.New("snapshots.backend=restic requires snapshots.restic.repository and snapshots.restic.password_file")
		}
		b = snapshot.NewRestic(repo, pw, snapshotCLIRunner)
	case "proxmox":
		pxCfg := loaded.Snapshots.Proxmox
		insecureSkip := pxCfg.TLS.InsecureSkipVerify
		if pxCfg.InsecureTLS {
			logger.Warn("snapshots: proxmox.insecure_tls is deprecated; use proxmox.tls.insecure_skip_verify")
			insecureSkip = true
		}
		px, err := snapshot.NewProxmox(snapshot.ProxmoxConfig{
			URL:                pxCfg.URL,
			Token:              pxCfg.Token,
			Node:               pxCfg.Node,
			VMID:               pxCfg.VMID,
			Kind:               snapshot.ProxmoxKind(pxCfg.Kind),
			CAFile:             pxCfg.TLS.CAFile,
			InsecureSkipVerify: insecureSkip,
			Logger:             logger,
		})
		if err != nil {
			return nil, fmt.Errorf("snapshots.backend=proxmox is misconfigured: %w", err)
		}
		b = px
	default:
		return nil, fmt.Errorf("snapshots.backend %q is not implemented (implemented: %s)", name, implementedSnapshotBackends)
	}
	ctx, cancel := context.WithTimeout(context.Background(), snapshotProbeTimeout)
	defer cancel()
	if !b.Available(ctx) {
		return nil, fmt.Errorf("snapshots.backend=%s is unavailable on this host: %s", name, snapshotUnavailableReason(name))
	}
	if err := probeSnapshotTool(ctx, name, loaded.Snapshots.Restic.PasswordFile); err != nil {
		return nil, err
	}
	logger.Info("snapshots: backend ready", "backend", b.Name())
	return b, nil
}

// probeSnapshotTool proves the CLI tool behind a backend can actually run
// here, not merely that it is on PATH (the official image always ships the
// tools, so PATH presence says nothing about /dev/zfs access, delegation or
// a readable restic password file). Non-CLI backends need no probe.
func probeSnapshotTool(ctx context.Context, name, resticPasswordFile string) error {
	var cmd []string
	switch name {
	case "zfs":
		cmd = []string{"zfs", "version"}
	case "btrfs":
		cmd = []string{"btrfs", "--version"}
	case "restic":
		cmd = []string{"restic", "version"}
	default:
		return nil
	}
	if name == "restic" {
		f, err := os.Open(resticPasswordFile) // #nosec G304 G703 -- operator-configured restic password_file path; opened only to prove readability, never read
		if err != nil {
			return fmt.Errorf("snapshots.backend=restic: snapshots.restic.password_file is not readable: %v", errors.Unwrap(err))
		}
		_ = f.Close()
	}
	var runner snapshot.Runner = snapshot.ExecRunner{}
	if snapshotCLIRunner != nil {
		runner = snapshotCLIRunner
	}
	out, err := runner.Run(ctx, cmd[0], cmd[1:]...)
	if err == nil {
		return nil
	}
	msg := fmt.Sprintf("snapshots.backend=%s: `%s` failed on this host", name, strings.Join(cmd, " "))
	if name != "restic" {
		if line := firstLine(string(out)); line != "" {
			msg += ": " + line
		} else if line := firstLine(err.Error()); line != "" {
			msg += ": " + line
		}
	}
	if name == "zfs" {
		msg += " (the container needs --device /dev/zfs and `zfs allow` delegation for its uid, or run on the host)"
	}
	return errors.New(msg)
}

// firstLine returns the first non-empty line of s, trimmed.
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// snapshotUnavailableReason names the missing tool or reachability gap.
func snapshotUnavailableReason(name string) string {
	switch name {
	case "zfs", "btrfs", "restic":
		return "the `" + name + "` command was not found on PATH (install it, or use the official image)"
	case "proxmox":
		return "the Proxmox API did not answer the availability probe (check url, token and TLS settings)"
	}
	return "backend reported unavailable"
}

// buildSnapshotBackend is the warn-and-continue form used by observational
// callers (API state, snapshot CLI, serve) that must not abort startup:
// any build failure is logged and yields nil. Auto-apply paths use
// buildSnapshotBackendStrict via enforceSnapshotApply instead.
func buildSnapshotBackend(loaded *config.Config, cs *configstore.Store, logger *slog.Logger) snapshot.Backend {
	b, err := buildSnapshotBackendStrict(loaded, cs, logger)
	if err != nil {
		logger.Warn("snapshots: backend not usable; running without snapshots", "err", err)
		return nil
	}
	return b
}

// filterByApproval drops events for which the user has already recorded
// a decision (approved or rejected). Returns the kept events and a count
// of decided-and-silenced ones for output rendering. A nil store is the
// no-op.
//
// Decisions take priority over TTL dedup: an approved or rejected
// (container, digest) is silenced forever, not just within a window.
//
// considered names the containers the apply phase looked at this cycle. An
// approved event among them with no apply attempt was HELD (no scanner,
// failed before, no digest, label problems). It keeps notifying, so an
// approval never turns into silence.
func filterByApproval(st *store.Store, events []notifier.Event, applied map[string]applyOutcome, considered map[string]bool, logger *slog.Logger) ([]notifier.Event, int) {
	if st == nil {
		return events, 0
	}
	kept := make([]notifier.Event, 0, len(events))
	decided := 0
	for _, e := range events {
		// A decision silences "update available" noise, never an alarm (the
		// rollback/failure/gate-block of an approved update must be seen), and
		// never the outcome of an apply attempt this cycle: every auto-apply of
		// an unsigned image is an approved one.
		if _, ok := applied[e.Container]; ok || e.IsFailure() {
			kept = append(kept, e)
			continue
		}
		// A monitor-only container is never applied, so an approval does
		// nothing for it: keep reporting rather than go quiet.
		if e.MonitorOnly {
			kept = append(kept, e)
			continue
		}
		key := store.ApprovalKey{ContainerID: e.Container, RegistryDigest: e.RegistryDigest}
		rec, err := st.LookupDecision(key)
		if err != nil {
			// Fail open — better to over-notify than to suppress on a store
			// failure.
			logger.Warn("approval lookup failed; sending event anyway", "container", e.Container, "err", err)
			kept = append(kept, e)
			continue
		}
		if rec == nil {
			kept = append(kept, e)
			continue
		}
		if considered[e.Container] && rec.Decision == store.DecisionApproved {
			kept = append(kept, e)
			continue
		}
		// An approval older than a failure of the same digest no longer
		// covers it: the update is held until approved again, so keep
		// reminding (dedup TTL still applies) instead of going silent.
		if rec.Decision == store.DecisionApproved {
			failed, ferr := st.LookupFailedDigest(e.RegistryDigest)
			if ferr != nil || (failed != nil && !rec.DecidedAt.After(failed.FailedAt)) {
				kept = append(kept, e)
				continue
			}
		}
		// User has already decided about this exact (container, digest).
		// No notification needed regardless of TTL.
		decided++
	}
	return kept, decided
}

// markSentEvents records what was delivered, per event and channel, so an
// alert that did not arrive is never recorded as sent:
//
//   - No channel delivered it: no record; the next scan sends it everywhere.
//   - Some did: recorded, with the channels that failed. The next scan retries
//     those alone, so a dead channel does not repeat the alert on a live one.
//
// skip, when non-nil, names events to leave unrecorded.
func markSentEvents(st *store.Store, events []notifier.Event, results []notifier.DispatchResult, when time.Time, logger *slog.Logger, skip func(notifier.Event) bool) {
	if st == nil {
		return
	}
	for i, e := range events {
		if skip != nil && skip(e) {
			continue
		}
		delivered, failed := deliveryOf(i, results)
		if !delivered {
			continue
		}
		key, legacy := dedupKeyWithLegacy(e) // always write under the new ID-keyed form
		var err error
		if len(e.OnlyChannels) > 0 {
			err = st.SetUndelivered(failed, key, legacy)
		} else {
			err = st.MarkNotified(key, store.NotificationRecord{
				ContainerName: e.Container,
				Image:         e.Image,
				Level:         e.Risk,
				Undelivered:   failed,
			}, when)
		}
		if err != nil {
			logger.Warn("could not mark notification as sent", "container", e.Container, "err", err)
		}
	}
}

// deliveryOf reports whether any channel delivered event i, and which failed.
func deliveryOf(i int, results []notifier.DispatchResult) (delivered bool, failed []string) {
	for _, r := range results {
		if slices.Contains(r.Undelivered, i) {
			failed = append(failed, r.Notifier)
		} else if slices.Contains(r.Delivered, i) {
			delivered = true
		}
	}
	return delivered, failed
}

// blockedDedupSuffix marks the dedup key of a trust-gate block; stored
// records keep the existing shape, only the digest string differs.
const blockedDedupSuffix = "|blocked"

// dedupKeyWithLegacy returns the new (Container.ID-keyed) primary key plus
// the legacy (Container.Name-keyed) fallback. Pre-Phase-10 Bulwark keyed
// dedup state on the container name; existing on-disk records still resolve
// via the legacy key until they age out.
//
// When ContainerID is empty (synthetic events / older event sources), the
// primary key falls back to Name and legacy is set to the same key — no
// behavioural change vs. the legacy code path.
func dedupKeyWithLegacy(e notifier.Event) (primary, legacy store.NotificationKey) {
	id := e.ContainerID
	if id == "" {
		id = e.Container
	}
	digest := e.RegistryDigest
	if e.IsFailure() && e.Action == types.ActionBlocked {
		// Distinct key so an earlier "update available" record for this
		// digest does not silence the first trust-gate block.
		digest += blockedDedupSuffix
	}
	primary = store.NotificationKey{ContainerID: id, RegistryDigest: digest}
	legacy = store.NotificationKey{ContainerID: e.Container, RegistryDigest: digest}
	return primary, legacy
}

// buildScanRecord materializes a store.ScanRecord from the in-memory results
// and dispatch outcomes. Stays in sync with writeScanJSON's per-result fields.
func buildScanRecord(results []scanner.Result, dispatch []notifier.DispatchResult, started, finished time.Time) store.ScanRecord {
	rec := store.ScanRecord{StartedAt: started, FinishedAt: finished}
	host, _ := os.Hostname()
	rec.Host = host
	rec.Summary.Total = len(results)
	rec.Results = make([]store.ScanResultRecord, 0, len(results))
	for _, r := range results {
		rr := store.ScanResultRecord{
			ContainerID:     r.Container.ID,
			ContainerName:   r.Container.Name,
			Image:           r.Container.Image,
			ComposeProject:  r.Container.ComposeProject(),
			Skipped:         r.Skipped,
			SkipReason:      r.SkipReason,
			UpdateAvailable: r.HasUpdate(),
			LocalDigest:     r.LocalDigest,
			RegistryDigest:  r.RegistryDigest,
			NotesSource:     r.NotesSource,
		}
		if r.Err != nil {
			rr.Error = r.Err.Error()
			rec.Summary.Errored++
		} else if r.Skipped {
			rec.Summary.Skipped++
		} else if r.Assessment != nil {
			rr.Level = r.Assessment.Level
			rr.Kind = r.Assessment.Delta.Kind
			rr.Confidence = r.Assessment.Confidence
			rr.From = r.Assessment.Delta.From
			rr.To = r.Assessment.Delta.To
			rr.Rationale = r.Assessment.Rationale
			rr.ReleaseURL = r.Assessment.ReleaseURL
			rr.Security = r.Assessment.Security
			if r.DigestUnknown() {
				rec.Summary.Unknown++
			}
			if rr.UpdateAvailable {
				rec.Summary.Pending++
				switch r.Assessment.Level {
				case types.RiskBreaking:
					rec.Summary.Breaking++
				case types.RiskReview:
					rec.Summary.Review++
				case types.RiskSafe:
					rec.Summary.Safe++
				}
			}
		}
		rec.Results = append(rec.Results, rr)
	}
	return rec
}

// jsonResult is the wire shape of a scan result; mirrors scanner.Result but
// uses string-typed fields for type-safe JSON consumers.
type jsonResult struct {
	Container       string   `json:"container"`
	Image           string   `json:"image"`
	ComposeProject  string   `json:"compose_project,omitempty"`
	Skipped         bool     `json:"skipped"`
	SkipReason      string   `json:"skip_reason,omitempty"`
	UpdateAvailable bool     `json:"update_available"`
	UpdateUnknown   bool     `json:"update_unknown,omitempty"` // no running digest: update_available=false is not a verdict
	LocalDigest     string   `json:"local_digest,omitempty"`
	RegistryDigest  string   `json:"registry_digest,omitempty"`
	Level           string   `json:"level,omitempty"`
	Confidence      string   `json:"confidence,omitempty"`
	Kind            string   `json:"kind,omitempty"`
	Rationale       string   `json:"rationale,omitempty"`
	From            string   `json:"from,omitempty"`
	To              string   `json:"to,omitempty"`
	NotesSource     string   `json:"notes_source,omitempty"`
	ReleaseURL      string   `json:"release_url,omitempty"`
	MatchedTokens   []string `json:"matched_tokens,omitempty"`
	Error           string   `json:"error,omitempty"`
}

func writeScanJSON(w io.Writer, results []scanner.Result, dispatch []notifier.DispatchResult) error {
	out := make([]jsonResult, 0, len(results))
	for _, r := range results {
		jr := jsonResult{
			Container:       r.Container.Name,
			Image:           r.Container.Image,
			ComposeProject:  r.Container.ComposeProject(),
			Skipped:         r.Skipped,
			SkipReason:      r.SkipReason,
			UpdateAvailable: r.HasUpdate(),
			UpdateUnknown:   r.DigestUnknown(),
			LocalDigest:     r.LocalDigest,
			RegistryDigest:  r.RegistryDigest,
			NotesSource:     r.NotesSource,
		}
		if r.Err != nil {
			jr.Error = r.Err.Error()
		}
		if r.Assessment != nil {
			jr.Level = r.Assessment.Level.String()
			jr.Confidence = r.Assessment.Confidence.String()
			jr.Kind = r.Assessment.Delta.Kind.String()
			jr.Rationale = r.Assessment.Rationale
			jr.From = r.Assessment.Delta.From
			jr.To = r.Assessment.Delta.To
			jr.ReleaseURL = r.Assessment.ReleaseURL
			jr.MatchedTokens = r.Assessment.MatchedTokens
		}
		out = append(out, jr)
	}

	if len(dispatch) == 0 {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	// When notifications were dispatched, wrap results + per-channel outcomes
	// so machine consumers can act on both.
	type dispatchJSON struct {
		Notifier string `json:"notifier"`
		Sent     int    `json:"sent"`
		Skipped  int    `json:"skipped"`
		Error    string `json:"error,omitempty"`
	}
	envelope := struct {
		Results  []jsonResult   `json:"results"`
		Notifies []dispatchJSON `json:"notifications"`
	}{Results: out}
	for _, d := range dispatch {
		row := dispatchJSON{Notifier: d.Notifier, Sent: d.Sent, Skipped: d.Skipped}
		if d.Err != nil {
			row.Error = d.Err.Error()
		}
		envelope.Notifies = append(envelope.Notifies, row)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(envelope)
}

func writeDispatchSummary(w io.Writer, results []notifier.DispatchResult, dedupSilenced, approvalSilenced int) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Notifications:")
	for _, r := range results {
		switch {
		case r.Err != nil:
			fmt.Fprintf(w, "  %s: ERROR — %s\n", r.Notifier, r.Err.Error())
		case r.Sent == 0:
			fmt.Fprintf(w, "  %s: no events met threshold (%d filtered)\n", r.Notifier, r.Skipped)
		default:
			fmt.Fprintf(w, "  %s: sent %d (%d filtered)\n", r.Notifier, r.Sent, r.Skipped)
		}
	}
	if approvalSilenced > 0 {
		fmt.Fprintf(w, "  (%d event(s) silenced by recorded decision; clear with `bulwark queue clear`)\n", approvalSilenced)
	}
	if dedupSilenced > 0 {
		fmt.Fprintf(w, "  (%d event(s) silenced by dedup; use --dedup-ttl=0 to disable)\n", dedupSilenced)
	}
}

// writeScanText prints a human-friendly scan report. Each container occupies
// one line for the header and an indented detail block when a verdict exists.
func writeScanText(w io.Writer, results []scanner.Result, color bool) error {
	c := palette(color)

	// Compute the column width for container names so the output stays aligned.
	maxName := len("CONTAINER")
	for _, r := range results {
		if n := len(r.Container.Name); n > maxName {
			maxName = n
		}
	}

	// Sort: errors first, then breaking, review, safe, unknown, no-update, skipped — so
	// the most actionable items are at the top of the list.
	sorted := append([]scanner.Result(nil), results...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return scanRank(sorted[i]) < scanRank(sorted[j])
	})

	header := fmt.Sprintf("%-*s  %s", maxName, "CONTAINER", "IMAGE")
	fmt.Fprintln(w, header)
	fmt.Fprintln(w, strings.Repeat("─", len(header)))

	for _, r := range sorted {
		fmt.Fprintf(w, "%-*s  %s\n", maxName, r.Container.Name, r.Container.Image)

		switch {
		case r.Err != nil:
			fmt.Fprintf(w, "    %sERROR%s  %s\n", c.red, c.reset, r.Err.Error())
		case r.Skipped:
			fmt.Fprintf(w, "    %sSKIPPED%s  %s\n", c.dim, c.reset, r.SkipReason)
		case r.DigestUnknown():
			fmt.Fprintf(w, "    %sUNKNOWN%s  %s\n", c.yellow, c.reset, scanner.UnknownDigestReason)
		case !r.HasUpdate():
			fmt.Fprintf(w, "    %sno update%s  digest %s\n", c.dim, c.reset, shortDigest(r.RegistryDigest))
		default:
			a := r.Assessment
			label, levelColor := levelLabel(a.Level, c)
			fmt.Fprintf(w, "    %s%s%s  %s  %s → %s  (%s)\n",
				levelColor, label, c.reset,
				a.Delta.Kind,
				a.Delta.From, a.Delta.To,
				a.Confidence,
			)
			if a.Rationale != "" {
				fmt.Fprintf(w, "    %s\n", a.Rationale)
			}
			if r.NotesSource != "" {
				fmt.Fprintf(w, "    notes: %s\n", r.NotesSource)
			}
			if a.ReleaseURL != "" {
				fmt.Fprintf(w, "    %s\n", a.ReleaseURL)
			}
		}
		fmt.Fprintln(w)
	}

	// Summary line.
	pending, breaking, review, safe, skipped, errored, unknown := 0, 0, 0, 0, 0, 0, 0
	for _, r := range results {
		switch {
		case r.Err != nil:
			errored++
		case r.Skipped:
			skipped++
		case r.DigestUnknown():
			unknown++
		case !r.HasUpdate():
			// nothing
		default:
			pending++
			switch r.Assessment.Level {
			case types.RiskBreaking:
				breaking++
			case types.RiskReview:
				review++
			case types.RiskSafe:
				safe++
			}
		}
	}
	fmt.Fprintf(w, "%d update(s) pending: %d breaking, %d review, %d safe.  %d skipped, %d error, %d unknown.\n",
		pending, breaking, review, safe, skipped, errored, unknown)
	return nil
}

func scanRank(r scanner.Result) int {
	switch {
	case r.Err != nil:
		return 0
	case r.Skipped:
		return 6
	case r.DigestUnknown():
		return 4
	case !r.HasUpdate():
		return 5
	}
	switch r.Assessment.Level {
	case types.RiskBreaking:
		return 1
	case types.RiskReview:
		return 2
	case types.RiskSafe:
		return 3
	}
	return 4
}

func levelLabel(l types.RiskLevel, c colors) (string, string) {
	switch l {
	case types.RiskBreaking:
		return "BREAKING", c.red
	case types.RiskReview:
		return "REVIEW", c.yellow
	case types.RiskSafe:
		return "SAFE", c.green
	default:
		return strings.ToUpper(l.String()), c.dim
	}
}

func shortDigest(d string) string {
	if d == "" {
		return "(unknown)"
	}
	if i := strings.Index(d, ":"); i >= 0 && len(d) > i+13 {
		return d[:i+13]
	}
	return d
}

type colors struct {
	red, green, yellow, dim, reset string
}

func palette(enabled bool) colors {
	if !enabled {
		return colors{}
	}
	return colors{
		red:    "\x1b[31m",
		green:  "\x1b[32m",
		yellow: "\x1b[33m",
		dim:    "\x1b[2m",
		reset:  "\x1b[0m",
	}
}

// isLikelyTTY uses the file-mode device flag to decide whether to emit ANSI
// colour. It's a best-effort heuristic and treats anything we can't introspect
// (bytes.Buffer in tests, pipes, etc.) as non-TTY so output stays clean.
func isLikelyTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// attachVerifyGate wires the verify-before-pull trust gate onto upd for
// `scan --apply`, using the same rule as the daemon: on unless the config says
// verify.enabled: false (then a loud warning, and nothing auto-applies).
// It returns the gate so the deploy-time eligibility check sees the same
// policy. A nil config means the built-in defaults. It fails closed (returns
// the error) on a broken verify block or gate build.
func attachVerifyGate(upd *updater.Updater, loaded *config.Config, logger *slog.Logger) (*verify.Gate, error) {
	if upd == nil {
		return nil, nil
	}
	cfg := loaded
	if cfg == nil {
		cfg = config.Defaults()
	}
	warning, err := cfg.ApplyVerifyDefaults(true)
	if err != nil {
		return nil, err
	}
	if warning != "" {
		logger.Warn("scan: !!! " + warning)
	}
	for _, adv := range cfg.VerifyWarnings() {
		logger.Warn("scan: verify config advisory", "detail", adv)
	}
	if !cfg.Verify.Enabled {
		return nil, nil
	}
	gate, err := buildVerifyGate(cfg)
	if err != nil {
		return nil, err
	}
	upd.Verify = gate
	return gate, nil
}
