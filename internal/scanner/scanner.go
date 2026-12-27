// Package scanner enumerates the containers running on the local host and
// asks the classifier whether any of them have a pending update worth
// surfacing. It is the integration point between the Docker socket client,
// the OCI registry client, the release-notes fetcher, and the classifier.
//
// The scanner is read-only — it never pulls, recreates, or otherwise mutates
// containers. Update orchestration arrives in a later phase.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/classifier"
	"github.com/maethrillian-mysterium/bulwark/internal/config"
	"github.com/maethrillian-mysterium/bulwark/internal/cve"
	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/releasenotes"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// DockerLister is the subset of the docker package the scanner depends on.
// Production wires in *docker.Client; tests use stubs.
type DockerLister interface {
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
	InspectImage(ctx context.Context, idOrRef string) (*docker.ImageInspect, error)
}

// DigestResolver is the subset of the registry package the scanner depends on.
type DigestResolver interface {
	Resolve(ctx context.Context, ref registry.Reference) (string, error)
}

// VersionReader is optionally implemented by the DigestResolver (the
// production *registry.Client does). It reads the image version label of a
// digest, which the classifier needs to judge a digest change on a floating
// tag such as "16" or "stable". A resolver without it, or a read that fails,
// leaves the evidence empty and the classifier fails closed to REVIEW.
type VersionReader interface {
	ImageVersion(ctx context.Context, ref registry.Reference, digest string) (string, error)
}

// ManifestChecker is implemented by the production *registry.Client. It
// reports whether the registry still serves digest in ref's repository.
type ManifestChecker interface {
	HasManifest(ctx context.Context, ref registry.Reference, digest string) (bool, error)
}

var _ ManifestChecker = (*registry.Client)(nil)

// NotesFetcher is the subset of the releasenotes package the scanner depends on.
// Optional — pass nil to skip the release-notes step.
type NotesFetcher interface {
	Fetch(ctx context.Context, ref registry.Reference) (releasenotes.Result, error)
}

// Scanner orchestrates a single one-shot scan.
type Scanner struct {
	Docker      DockerLister
	Registry    DigestResolver
	Notes       NotesFetcher           // optional
	Classifier  *classifier.Classifier // required
	Config      *config.Config         // optional; controls exclusion lists
	Concurrency int                    // workers performing per-container network calls; defaults to 4

	// CVE, when set, enables the security-urgency axis: after the stability
	// verdict the scanner diffs the current vs candidate image's
	// vulnerabilities and attaches a *types.SecurityAssessment. Optional.
	CVE          cve.Source
	CVEThreshold cve.Severity // minimum closed-CVE severity counted toward urgency

	// Logger receives one Warn per container per scan for unusable bulwark.*
	// labels. Optional; defaults to slog.Default().
	Logger *slog.Logger

	// TrustedLabels returns the operator's record of trust labels for a
	// container name (configstore.Store.TrustedLabels). A trust label
	// (docker.IsTrustLabel) is honoured only while its value matches this
	// record. nil means nothing is recorded: every trust label is ignored
	// and the container held (fail closed).
	TrustedLabels func(name string) map[string]string

	// FirstSeen returns when the candidate registry digest of a repository
	// was first seen (recording now on first sight); store.Store.FirstSeen.
	// nil means the age cannot be measured: with a cooldown configured the
	// update is deferred (fail closed). Used only by the image cooldown.
	FirstSeen func(repository, digest string, now time.Time) (time.Time, error)
	// Versions remembers version labels between scans (store.Store); nil means
	// every scan reads them again.
	Versions VersionStore
	// Now overrides the clock for the cooldown; nil means time.Now.
	Now func() time.Time
}

// Result is the per-container outcome of a scan.
type Result struct {
	Container      docker.Container
	Reference      registry.Reference
	Skipped        bool   // true means no classification was performed
	SkipReason     string // human-readable reason, populated when Skipped is true
	LocalDigest    string // digest of the image currently running, "" if unknown
	RegistryDigest string // digest the registry currently advertises for the same tag
	Assessment     *types.RiskAssessment
	NotesSource    string // human-readable source attribution, e.g. "github.com/owner/repo"
	// LabelProblems lists bulwark.* labels on the container that cannot be
	// honoured. The container is still scanned and notified about, but it is
	// held: never auto-applied until the labels are fixed.
	LabelProblems []string
	// MonitorOnly is true when the operator set bulwark.monitor-only on the
	// container: it is scanned and notified about, and never applied.
	MonitorOnly bool
	// Dependencies are the names from the operator's bulwark.depends-on label,
	// used only to order apply (SortByDependencies).
	Dependencies []string
	// ImageBakedLabels lists the bulwark.* label keys the running image baked
	// in. They have already been removed from Container.Labels; the apply
	// pipeline also removes them from the recreated container so they are not
	// carried forward as explicit labels onto the next image.
	ImageBakedLabels []string
	// Override is the merged overrides.containers entry for this container
	// (config.Overrides.ForContainer). Its risk is already folded into
	// Assessment; the apply pipeline reads its hooks when the container has
	// no bulwark.hook.* label for that hook. A label and an override that set
	// the same hook to different paths hold the container instead.
	Override config.ContainerOverride
	// HoldOnly marks a peer carried into the apply phase only so that it can
	// hold its compose project and bulwark.depends-on neighbours (a per-image
	// trigger's unselected peers). It is never applied or evaluated.
	HoldOnly bool
	// CooldownUntil is when a cooldown-deferred update becomes eligible; zero
	// when the age could not be measured. CooldownReason is non-empty when
	// the image cooldown defers this update (see Deferred).
	CooldownUntil  time.Time
	CooldownReason string
	Err            error // non-nil for unexpected errors; expected misses (e.g. unparseable ref) populate SkipReason instead
}

// HasUpdate reports whether the registry advertises a different digest than
// what's running locally. False when either side is unknown — callers should
// treat that as "uncertain" rather than "no update".
func (r Result) HasUpdate() bool {
	return r.LocalDigest != "" && r.RegistryDigest != "" && r.LocalDigest != r.RegistryDigest
}

// DigestUnknown reports whether the scan ran without an error but could not
// learn the running (or registry) digest, so it cannot tell whether an update
// exists. HasUpdate is false then, and must not be shown as "no update".
func (r Result) DigestUnknown() bool {
	return !r.Skipped && r.Err == nil && (r.LocalDigest == "" || r.RegistryDigest == "")
}

// Scan iterates the host's containers in parallel and returns per-container
// results. The slice order is stable (sorted by container name) so output is
// deterministic across runs.
//
// When all is true, stopped containers are included as well. Errors from the
// initial container listing are returned directly; per-container errors are
// surfaced via Result.Err so a single broken container doesn't fail the run.
func (s *Scanner) Scan(ctx context.Context, all bool) ([]Result, error) {
	if s == nil {
		return nil, errors.New("scanner: nil receiver")
	}
	if s.Docker == nil || s.Registry == nil || s.Classifier == nil {
		return nil, errors.New("scanner: Docker, Registry, and Classifier are required")
	}

	containers, err := s.Docker.ListContainers(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("scanner: list containers: %w", err)
	}

	// Three passes. A registry with a request limit refuses everything once it
	// is used up, so the checks that find updates come first and the reads that
	// only refine a verdict come last.
	checks := make([]check, len(containers))
	s.each(len(containers), func(i int) { checks[i] = s.checkOne(ctx, containers[i]) })
	versions := s.readVersions(ctx, checks)
	results := make([]Result, len(containers))
	s.each(len(containers), func(i int) { results[i] = s.judgeOne(ctx, checks[i], versions) })

	sort.SliceStable(results, func(i, j int) bool {
		return results[i].Container.Name < results[j].Container.Name
	})
	return results, nil
}

// each runs fn for 0..n-1 on the scan's workers and waits for all of them.
func (s *Scanner) each(n int, fn func(int)) {
	conc := s.Concurrency
	if conc <= 0 {
		conc = 4
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}()
	}
	wg.Wait()
}

func (s *Scanner) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// StateRestarting is the Docker container state of a crash-looping container.
const StateRestarting = "restarting"

const restartingSkipReason = "container is restarting (crash loop); skipped because docker.include_restarting is false " +
	"(set it to true to scan and manage restarting containers)"

// SkippedRestarting reports whether r was skipped because it is restarting
// (and for no other reason): the only skip reason that holds its stack.
func (r Result) SkippedRestarting() bool {
	return r.Skipped && r.SkipReason == restartingSkipReason
}

// UnknownDigestReason explains a DigestUnknown result to the operator.
const UnknownDigestReason = "The running image has no recorded registry digest for this repository (for example it was built locally, " +
	"loaded from a file, retagged from another repository, or could not be inspected), so bulwark cannot tell whether an update exists. " +
	"Pull the image and recreate the container to fix this."

// check is what the first pass learned about one container.
type check struct {
	Result
	done           bool // skipped or failed: there is nothing to judge
	overrides      docker.LabelOverrides
	runningVersion string // version label of the running image
}

// checkOne applies the filters and compares the running digest with the
// registry's. Pre-network filtering happens first so excluded containers don't
// burn network budget.
func (s *Scanner) checkOne(ctx context.Context, c docker.Container) check {
	// A container whose tag has moved to a newer image is listed by bare
	// image ID. Recover the reference first: the exclusion lists below match
	// on it, and it names the tag to check.
	c, refErr := docker.ResolveImageRef(ctx, s.Docker, c)
	// Label trust boundary: inspect the running image first so bulwark.*
	// labels its publisher baked in are dropped before anything reads them.
	// Every downstream consumer (opt-out, risk, hooks, snapshot, the verify
	// gate's break-glass) reads r.Container.Labels, so they only ever see
	// operator-set values. A trust label must then also match the operator's
	// record (TrustedLabels) below.
	var insp *docker.ImageInspect
	if c.ImageID != "" {
		if got, err := s.Docker.InspectImage(ctx, c.ImageID); err == nil {
			insp = got
		}
	}
	var labelSourceProblems, imageBaked []string
	enableUnverified := false // the operator's bulwark.enable could not be verified
	if insp != nil {
		src := docker.OperatorLabels(c.Labels, insp.Labels)
		c.Labels = src.Labels
		imageBaked = src.Removed
		labelSourceProblems = src.Problems
		if len(src.Removed) > 0 {
			s.logger().Warn("scan: ignoring bulwark label(s) baked into the image; only the operator may set them",
				"container", c.Name, "labels", strings.Join(src.Removed, ","))
		}
	} else if gated := docker.GatedLabels(c.Labels); len(gated) > 0 {
		// Fail closed: without the image's labels we cannot tell an
		// operator-set label from a publisher-baked one, so the container is
		// held from apply (never trusted) until the image can be inspected.
		labelSourceProblems = append(labelSourceProblems, fmt.Sprintf(
			"cannot verify that %s were set by the operator (running image could not be inspected)",
			strings.Join(gated, ", ")))
		// An unverifiable opt-out must hold, not hide: drop it so the
		// container is still scanned and notified about.
		if _, ok := c.Labels["bulwark.enable"]; ok {
			enableUnverified = true
			kept := make(map[string]string, len(c.Labels))
			for k, v := range c.Labels {
				if k != "bulwark.enable" {
					kept[k] = v
				}
			}
			c.Labels = kept
		}
	}
	// Label provenance (U10l): a trust label that survived the image check
	// may still have been copied from an EARLIER image by another tool, so
	// it is honoured only when it matches the operator's record.
	var recorded map[string]string
	if s.TrustedLabels != nil {
		recorded = s.TrustedLabels(c.Name)
	}
	enableUnrecorded, enableUnrecordedTrue := false, false
	if rec := docker.RecordedLabels(c.Labels, recorded); len(rec.Removed) > 0 {
		enableUnrecorded = slices.Contains(rec.Removed, "bulwark.enable")
		enableUnrecordedTrue = enableUnrecorded && docker.EnablesTrue(c.Labels["bulwark.enable"])
		c.Labels = rec.Labels
		labelSourceProblems = append(labelSourceProblems, rec.Problems...)
		s.logger().Warn("scan: ignoring trust label(s) not recorded as operator-set; record them with \"bulwark labels trust\"",
			"container", c.Name, "labels", strings.Join(rec.Removed, ","))
	}
	r := Result{Container: c, ImageBakedLabels: imageBaked}

	overrides := docker.ParseLabels(c.Labels)
	overrides.Problems = append(overrides.Problems, labelSourceProblems...)
	if s.Config != nil {
		r.Override = s.Config.Overrides.ForContainer(c.Name)
		// Two matching overrides.containers entries that disagree on a hook
		// hold the container, exactly like an unusable label.
		overrides.Problems = append(overrides.Problems, r.Override.Problems...)
		overrides.Problems = append(overrides.Problems, hookSourceConflicts(c.Labels, r.Override)...)
	}
	if !overrides.Enabled {
		r.Skipped = true
		r.SkipReason = "bulwark.enable=false on container"
		return check{Result: r, done: true}
	}
	// Opt-in mode: only an operator-set bulwark.enable=true manages a
	// container. Image-baked labels were already dropped above, so a publisher
	// cannot opt itself in. Unlabelled, mislabelled and unverifiable
	// (image not inspectable) containers are all ignored: fail closed.
	// An operator mistake we can see (an unverifiable or unparseable enable
	// label) is held and reported, not hidden: the container is scanned and
	// notified about but never applied.
	if s.Config.OptIn() && !overrides.OptedIn {
		switch {
		case enableUnverified:
			overrides.Problems = append(overrides.Problems, "opt-in mode: bulwark.enable could not be verified as operator-set (running image could not be inspected)")
		case hasEnableProblem(overrides.Problems):
			// ParseLabels already reported the bad value; hold it.
		case enableUnrecorded && !enableUnrecordedTrue:
			// An unrecorded enable that is not a plain opt-in (a typo, or
			// "false") holds, like every other dropped trust label: the
			// operator sees it rather than the container vanishing. The
			// problem is stated here too, so the hold does not depend on
			// RecordedLabels having reported it.
			overrides.Problems = append(overrides.Problems, "opt-in mode: bulwark.enable is not recorded as operator-set, so the container is not opted in")
		default:
			r.Skipped = true
			r.SkipReason = "opt-in mode: container lacks an operator-set bulwark.enable=true"
			switch {
			case slices.Contains(imageBaked, "bulwark.enable"):
				r.SkipReason += " (the image bakes one in, which is ignored; set a different spelling such as \"yes\" on the container and record it with \"bulwark labels trust\")"
			case enableUnrecorded:
				// An opt-in another tool may have copied from an earlier
				// image must not manage the container (U10l).
				r.SkipReason += " (bulwark.enable is set but not recorded as operator-set; if you set it, record it with \"bulwark labels trust --data-dir <dir> <container> bulwark.enable=<value>\")"
			}
			return check{Result: r, done: true}
		}
		// Invariant: in opt-in mode a container that did not opt in is
		// either skipped above or held here; it is never managed.
		if len(overrides.Problems) == 0 {
			r.Skipped = true
			r.SkipReason = "opt-in mode: container lacks an operator-set bulwark.enable=true"
			return check{Result: r, done: true}
		}
	}
	r.MonitorOnly = overrides.MonitorOnly
	if insp != nil { // an unverifiable depends-on label must not reorder peers
		r.Dependencies = overrides.DependsOn
	}
	// Fail closed on the apply side only: a bulwark.* label we cannot honour
	// (typo, not implemented yet, or bad value) holds the container (never
	// auto-applied, risk forced to at least REVIEW) but scanning continues so
	// update and security notifications still fire.
	r.LabelProblems = overrides.Problems
	if reason := s.matchExclusion(c); reason != "" {
		// Excluded containers never warn: nothing will be applied to them.
		r.Skipped = true
		r.SkipReason = reason
		return check{Result: r, done: true}
	}
	// Crash-looping containers: Docker's default list (all=false) includes
	// them because the daemon counts a restarting container as running. Skip
	// them unless docker.include_restarting is set, before any registry call.
	// This comes AFTER the opt-out, opt-in and exclusion checks so a container
	// that is excluded, opted out or not opted in is skipped for THAT reason
	// and never holds its stack; only this skip reason is a restarting hold.
	if c.State == StateRestarting && (s.Config == nil || !s.Config.Docker.IncludeRestarting) {
		r.Skipped = true
		r.SkipReason = restartingSkipReason
		return check{Result: r, done: true}
	}
	if len(overrides.Problems) > 0 {
		s.logger().Warn("scan: unusable bulwark label(s) or container override; container held from auto-apply until fixed",
			"container", c.Name, "problems", strings.Join(overrides.Problems, "; "))
	}

	if refErr != nil {
		r.Err = refErr
		return check{Result: r, done: true}
	}
	if docker.IsBareImageID(c.Image, c.ImageID) {
		// Never look an ID up as if it were a Docker Hub repository. This is
		// an error, not a skip: a skipped container releases its compose
		// stack, and one recreated by ID (an emergency rollback, say) must
		// keep holding it from memory.
		r.Err = errors.New("container was created from an image ID, so there is no tag to check; recreate it from repository:tag")
		return check{Result: r, done: true}
	}
	ref, err := registry.Parse(c.Image)
	if err != nil || ref.Repository == "" {
		r.Skipped = true
		r.SkipReason = fmt.Sprintf("image reference %q could not be parsed", c.Image)
		return check{Result: r, done: true}
	}
	if ref.Tag == "" {
		r.Skipped = true
		r.SkipReason = "container is digest-pinned; updates can't be detected without a tag"
		return check{Result: r, done: true}
	}
	r.Reference = ref

	// Discover the digest of what's currently running, as the daemon recorded
	// it. A digest the container itself is pinned to wins over the others.
	r.LocalDigest = insp.DigestFor(ref.FullName(), ref.Digest)

	regDigest, err := s.Registry.Resolve(ctx, ref)
	if err != nil {
		r.Err = fmt.Errorf("registry resolve: %w", err)
		var refused *registry.RateLimitError
		if errors.As(err, &refused) {
			r.Err = fmt.Errorf("cannot tell whether an update exists: %w", err)
		}
		return check{Result: r, done: true}
	}
	r.RegistryDigest = regDigest
	// The running image may record several digests of this repository; if the
	// registry's current one is among them, that is what runs (see DigestFor).
	r.LocalDigest = insp.DigestFor(ref.FullName(), regDigest, ref.Digest)

	out := check{Result: r, overrides: overrides}
	if insp != nil {
		out.runningVersion = strings.TrimSpace(insp.Labels[classifier.OCIVersionLabel])
	}
	return out
}

// judgeOne classifies the outcome of a check.
func (s *Scanner) judgeOne(ctx context.Context, chk check, versions versionReads) Result {
	r := chk.Result
	if chk.done {
		return r
	}
	c, ref, overrides := r.Container, r.Reference, chk.overrides

	// Build the inputs to the classifier. The current ImageInfo carries the
	// digest the local daemon has; the available ImageInfo carries the digest
	// the registry now advertises. When the local digest is unknown, the
	// classifier still produces a verdict (low confidence) based on the tag.
	current := types.ImageInfo{Repository: ref.FullName(), Tag: ref.Tag, Digest: r.LocalDigest}
	available := types.ImageInfo{Repository: ref.FullName(), Tag: ref.Tag, Digest: r.RegistryDigest}

	var notes *classifier.ReleaseNotes
	if s.Notes != nil && r.HasUpdate() {
		// Skip the network round-trip to GitHub when there's nothing to update;
		// release notes for the *current* digest are uninteresting.
		res, ferr := s.Notes.Fetch(ctx, ref)
		if ferr == nil {
			if res.Found() {
				notes = &classifier.ReleaseNotes{URL: res.Notes.URL, Body: res.Notes.Body, Resolved: true}
				r.NotesSource = res.Source.String()
			} else if res.Source != (releasenotes.Source{}) {
				r.NotesSource = res.Source.String() + " (no release found)"
			}
		}
		// Note fetch failures are intentionally non-fatal — we want the verdict.
	}

	evidence, unread := versions.evidence(chk)
	assessment, err := s.Classifier.ClassifyWithEvidence(ctx, current, available, notes, evidence)
	if err != nil {
		r.Err = fmt.Errorf("classify: %w", err)
		return r
	}
	if unread != nil {
		assessment.Rationale += " The new image's version was not read this time (" + unread.Error() + "); a later scan tries again."
	}

	if assessment.Level < types.RiskReview {
		if why := s.unprovenOrigin(ctx, r); why != "" {
			assessment.Level = types.RiskReview
			assessment.Confidence = types.ConfidenceLow
			assessment.Rationale = why
		}
	}

	if r.DigestUnknown() {
		// Without the running digest the classifier compares tags only and
		// finds nothing to report. That is not a verdict: say so.
		if assessment.Level < types.RiskReview {
			assessment.Level = types.RiskReview
		}
		assessment.Confidence = types.ConfidenceLow
		assessment.Rationale = UnknownDigestReason
		s.logger().Warn("scan: cannot tell whether an update exists", "container", c.Name, "image", c.Image, "reason", UnknownDigestReason)
	}

	// Stack-level YAML override applies first, then the per-container YAML
	// override, then the per-container label; each can still ratchet up (same "never silently downgrade" invariant
	// every other ratchet in this codebase respects).
	if stackOverride := s.stackRiskOverride(c); stackOverride > assessment.Level {
		assessment.Level = stackOverride
		assessment.Rationale = fmt.Sprintf("Risk pinned to %s by stack override. (%s)", stackOverride, assessment.Rationale)
	}
	if cov := r.Override; cov.Risk > assessment.Level {
		assessment.Level = cov.Risk
		assessment.Rationale = fmt.Sprintf("Risk pinned to %s by container override %q. (%s)", cov.Risk, cov.RiskPattern, assessment.Rationale)
	}
	if overrides.RiskOverride != types.RiskUnknown && overrides.RiskOverride > assessment.Level {
		// Labels can only ratchet risk *up*, never down — same invariant as
		// the keyword scanner.
		assessment.Level = overrides.RiskOverride
		assessment.Rationale = fmt.Sprintf("Risk pinned to %s by container label. (%s)", overrides.RiskOverride, assessment.Rationale)
	}
	// Security-urgency axis (opt-in). With a CVE source wired, diff the
	// current vs candidate image's vulnerabilities and attach the resulting
	// urgency. This is additive: it never mutates assessment.Level. Lookup
	// failures are non-fatal — the stability verdict still stands.
	if s.CVE != nil && r.HasUpdate() {
		curV, cerr := s.CVE.Vulns(ctx, current.Reference())
		candV, nerr := s.CVE.Vulns(ctx, available.Reference())
		if cerr == nil && nerr == nil {
			sa := cve.AssessUpgrade(curV, candV, s.CVEThreshold)
			if sa.ClosedCount > 0 {
				sa.Source = "trivy"
				assessment.Security = &sa
			}
		}
	}
	if r.MonitorOnly {
		assessment.Rationale = "MONITOR-ONLY (bulwark.monitor-only): reported, never applied. (" + assessment.Rationale + ")"
	}
	if len(overrides.Problems) > 0 {
		if assessment.Level < types.RiskReview {
			assessment.Level = types.RiskReview
		}
		assessment.Rationale = "HELD from auto-apply, fix container labels or overrides: " +
			strings.Join(overrides.Problems, "; ") + ". (" + assessment.Rationale + ")"
	}
	s.applyCooldown(&r, assessment)
	r.Assessment = assessment
	return r
}

// unprovenOrigin returns why an update must not be called SAFE when the
// registry does not know the running digest, or "" when it does (or there is
// no update). The containerd image store records a repository digest for every
// image, including one built locally or retagged under a public name, so a
// recorded digest does not prove the image came from that repository. "The
// same tag was rebuilt" is only a safe verdict for an image that did.
// Publishers also delete old untagged manifests, so this asks for a review
// rather than hiding the update.
func (s *Scanner) unprovenOrigin(ctx context.Context, r Result) string {
	if !r.HasUpdate() {
		return ""
	}
	return UnprovenOrigin(ctx, s.Registry, r.Reference, r.LocalDigest)
}

// UnprovenOrigin is that check for one running digest. A resolver that is not
// a ManifestChecker cannot tell, and gives "".
func UnprovenOrigin(ctx context.Context, resolver any, ref registry.Reference, digest string) string {
	mc, ok := resolver.(ManifestChecker)
	if !ok {
		return ""
	}
	known, err := mc.HasManifest(ctx, ref, digest)
	switch {
	case err != nil:
		return "The registry could not confirm that the running image came from this repository (" + err.Error() + "), so the update is not proven to be a rebuild of it."
	case !known:
		return "The registry does not have the running image's digest: it was built or retagged locally, or the publisher has deleted it. The update may replace a different image."
	}
	return ""
}

func hasEnableProblem(problems []string) bool {
	for _, p := range problems {
		if strings.HasPrefix(p, "bulwark.enable=") {
			return true
		}
	}
	return false
}

// hookSourceConflicts reports every hook that the container's own
// bulwark.hook.* label and the matching overrides.containers entry both set,
// to different paths. Neither source silently replaces the other (a label
// must never quietly drop a backup hook the config asks for), so the
// container is held until the operator makes them agree or removes one.
func hookSourceConflicts(labels map[string]string, ov config.ContainerOverride) []string {
	var out []string
	for _, h := range []struct{ label, field, fromConfig string }{
		{"bulwark.hook.pre-update", "pre_update_hook", ov.PreUpdateHook},
		{"bulwark.hook.post-update", "post_update_hook", ov.PostUpdateHook},
		{"bulwark.hook.rollback", "rollback_hook", ov.RollbackHook},
	} {
		if v := labels[h.label]; v != "" && h.fromConfig != "" && v != h.fromConfig {
			out = append(out, fmt.Sprintf("label %s=%q disagrees with overrides.containers %s=%q; make them match or remove one",
				h.label, v, h.field, h.fromConfig))
		}
	}
	return out
}

// stackRiskOverride returns the parsed RiskLevel from the stack-level YAML
// override (`overrides.stacks.<compose-project>.risk_override`), or
// RiskUnknown when no project label is set or no override matches.
//
// Stack overrides are the operator-friendly counterpart to per-container
// labels: rather than annotating every service in `media` with
// `bulwark.risk: review`, set it once in `overrides.stacks.media.risk_override`
// and every container in that Compose project inherits it.
func (s *Scanner) stackRiskOverride(c docker.Container) types.RiskLevel {
	if s.Config == nil {
		return types.RiskUnknown
	}
	project := c.ComposeProject()
	if project == "" {
		return types.RiskUnknown
	}
	ov, ok := s.Config.Overrides.Stacks[project]
	if !ok || ov.RiskOverride == "" {
		return types.RiskUnknown
	}
	return types.ParseRiskLevel(ov.RiskOverride)
}

// matchExclusion returns a non-empty reason string when the container is
// excluded by the loaded config, or "" otherwise.
func (s *Scanner) matchExclusion(c docker.Container) string {
	if s.Config == nil {
		return ""
	}
	for _, n := range s.Config.Exclude.Containers {
		if n == c.Name {
			return "container excluded by config"
		}
	}
	if proj := c.ComposeProject(); proj != "" {
		for _, n := range s.Config.Exclude.Stacks {
			if n == proj {
				return "stack excluded by config"
			}
		}
	}
	for _, pat := range s.Config.Exclude.Images {
		if matched, _ := path.Match(pat, c.Image); matched {
			return "image excluded by config"
		}
		// Also try matching against the repository portion (without tag),
		// which is how users most naturally write "postgres:*".
		if i := strings.LastIndex(c.Image, ":"); i >= 0 {
			if matched, _ := path.Match(pat, c.Image[:i]); matched {
				return "image excluded by config"
			}
		}
	}
	return ""
}
