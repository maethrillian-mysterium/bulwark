// Package reconcile implements the trust engine deploy-time reconcile flow: given a
// detected image update (from a DIUN webhook or a manual `bulwark reconcile`),
// it resolves the authoritative multi-arch INDEX digest (digest pinning), runs the trust
// gate (signature + provenance + vulnerability), and — per an internal note — QUEUES a
// verified update as a canary candidate for MANUAL promotion. A blocked update
// is held (audited + surfaced), never queued. Auto-starting the canary is opt-in
// and deferred to a later phase.
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/registry"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/internal/verify"
)

// Update is a detected image update to reconcile.
type Update struct {
	Ref         string // image reference, e.g. "nginx:1.27"
	Stack       string // stack name; the pins key is "<stack>/<service>"
	Service     string // service name
	ComposePath string // host compose file, when known (for later rollback)
	Source      string // adapter/source label for the pin record

	// ReleaseURL and Changelog pre-fill the candidate's review (changelog
	// link and a short excerpt) when the caller knows them. Both optional;
	// the URL is kept only when it is http(s).
	ReleaseURL string
	Changelog  string

	// NewTag is true when the update was reached through the repository-level
	// fallback: the announced tag differs from the tag the container runs
	// (running app:1.2.3, announced app:1.2.4). Such an update must not
	// overwrite a pin that governs what is running now: see the existing-pin
	// guard in Reconcile.
	NewTag bool
}

func (u Update) key() string { return u.Stack + "/" + u.Service }

// IndexResolver resolves the authoritative multi-arch INDEX digest for a ref
// into a PinRecord skeleton (IndexDigest/MediaType/Arches populated).
type IndexResolver interface {
	ResolveIndex(ctx context.Context, ref string) (store.PinRecord, error)
}

// Verdicter evaluates the deploy-time trust gate for a pinned reference.
type Verdicter interface {
	Evaluate(ctx context.Context, in verify.Input) verify.Verdict
}

// Recorder queues a candidate pin (satisfied by *store.PinStore). Get lets
// the reconcile see the record it would replace.
type Recorder interface {
	Set(key string, rec store.PinRecord) error
	// SetIf writes rec only when ok approves the record that exists at write
	// time (re-read under a cross-process lock); ok's error aborts the write.
	SetIf(key string, rec store.PinRecord, ok func(existing *store.PinRecord) error) error
	Get(key string) (store.PinRecord, bool, error)
}

// Auditor appends an audit event (satisfied by *store.Store).
type Auditor interface {
	Audit(store.AuditEvent)
}

// Outcome summarises one reconcile.
type Outcome struct {
	Key       string
	PinnedRef string // ref@sha256:<index>
	Decision  verify.Decision
	Queued    bool // recorded as a candidate for manual promotion
	Held      bool // gate blocked; not queued
	Reasons   []string
}

// Reconciler drives capture -> gate -> queue/hold. All collaborators are
// interfaces so the flow is unit-testable without a registry, Docker, or disk.
type Reconciler struct {
	Resolve IndexResolver
	Gate    Verdicter
	Pins    Recorder // optional; when nil, a verified update is not persisted
	Audit   Auditor  // optional
	Now     func() time.Time

	// AutoStartCanary is opt-in (an internal note). When false (the default), a verified
	// update is queued as a candidate for MANUAL promotion and the canary is not
	// started automatically. Auto-start is deferred to a later phase.
	AutoStartCanary bool
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Reconcile resolves, gates, and queues/holds one detected update. It is
// fail-safe: a resolver error is returned (nothing is queued); a gate BLOCK
// holds the update; allow/warn/break-glass queue a candidate.
func (r *Reconciler) Reconcile(ctx context.Context, u Update) (Outcome, error) {
	out := Outcome{Key: u.key()}
	if r.Resolve == nil || r.Gate == nil {
		return out, fmt.Errorf("reconcile: a resolver and a gate are required")
	}
	if u.Service == "" || u.Stack == "" {
		return out, fmt.Errorf("reconcile: stack and service are required")
	}

	rec, err := r.Resolve.ResolveIndex(ctx, u.Ref)
	if err != nil {
		return out, fmt.Errorf("reconcile: resolve index digest for %q: %w", u.Ref, err)
	}
	if rec.IndexDigest == "" {
		return out, fmt.Errorf("reconcile: resolver returned an empty index digest for %q", u.Ref)
	}
	// Defense-in-depth trust boundary: a pin is only ever a canonical sha256
	// index digest. Refuse to gate/record anything else even if a resolver
	// (or a compromised one) hands back a non-digest value.
	if !registry.IsSHA256Digest(strings.ToLower(strings.TrimSpace(rec.IndexDigest))) {
		return out, fmt.Errorf("reconcile: resolver returned a non-sha256 index digest %q for %q — refusing to record a candidate", rec.IndexDigest, u.Ref)
	}
	rec.Ref = u.Ref
	rec.Service = u.Service
	if u.ComposePath != "" {
		rec.ComposePath = u.ComposePath
	}
	if u.Source != "" {
		rec.Source = u.Source
	}
	out.PinnedRef = u.Ref + "@" + rec.IndexDigest

	// Never overwrite a pin that governs what is running or carries rollback
	// data. Unreadable pin state fails closed (nothing is queued).
	if r.Pins != nil {
		existing, found, gerr := r.Pins.Get(u.key())
		if gerr != nil {
			return out, fmt.Errorf("reconcile: read existing pin: %w", gerr)
		}
		if found {
			if why := overwriteHold(existing, u); why != "" {
				out.Held = true
				out.Reasons = []string{why}
				r.audit(store.ActionReconcileHeld, u.key(), rec, "existing pin kept; update held — "+why)
				return out, nil
			}
			// A replaced record keeps the compose location it had. The
			// BackupPath is NOT inherited: a proposal's digest was never
			// written to compose, so a rollback must not restore a stale file.
			if rec.ComposePath == "" {
				rec.ComposePath = existing.ComposePath
			}
		}
	}

	v := r.Gate.Evaluate(ctx, verify.Input{PinnedRef: out.PinnedRef})
	out.Decision = v.Decision
	out.Reasons = v.Reasons

	if v.Blocked() {
		out.Held = true
		r.audit(store.ActionReconcileHeld, u.key(), rec, "gate blocked; update held — "+v.Summary())
		return out, nil
	}

	// Allowed (allow / warn / break-glass): queue a candidate for MANUAL
	// promotion. The gate has already confirmed a verified, digest-pinned ref.
	rec.CanaryState = store.CanaryCandidate
	rec.CapturedAt = r.now().UTC().Format(time.RFC3339)
	rec.Review = BuildReview(v, u, r.now())
	rec.Proposed = true
	if r.Pins != nil {
		// Re-check the hold against the record present at WRITE time, under
		// the store's cross-process lock: the gate is slow, and the canary CLI
		// may have changed the record since the early check above.
		var heldWhy string
		err := r.Pins.SetIf(u.key(), rec, func(existing *store.PinRecord) error {
			if existing == nil {
				return nil
			}
			if why := overwriteHold(*existing, u); why != "" {
				heldWhy = why
				return errOverwriteHeld
			}
			return nil
		})
		if errors.Is(err, errOverwriteHeld) {
			out.Held = true
			out.Reasons = []string{heldWhy}
			r.audit(store.ActionReconcileHeld, u.key(), rec, "existing pin kept; update held — "+heldWhy)
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("reconcile: record candidate pin: %w", err)
		}
	}
	out.Queued = true
	note := "verified; queued as candidate for manual promotion"
	if v.Decision == verify.DecisionWarn {
		note = "verified with warnings; queued as candidate for manual promotion"
	}
	r.audit(store.ActionReconcileQueued, u.key(), rec, note+" — "+v.Summary())
	// AutoStartCanary is intentionally deferred (an internal note default: manual).
	return out, nil
}

// errOverwriteHeld is the sentinel a SetIf predicate returns to refuse a write.
var errOverwriteHeld = errors.New("reconcile: existing pin held")

// overwriteHold says why a reconcile must not replace existing ("" when it
// may). An active canary is always held (any update): it carries rollback
// data. An update reached through the new-tag fallback replaces an existing
// record only when that record is itself a reconcile proposal still in the
// candidate state; a captured pin, a promoted pin or a legacy record describes
// what is running now and is kept. A captured (non-proposal) candidate that
// carries rollback data (BackupPath) is kept for any update. A same-tag update
// otherwise replaces as it always did, including a promoted pin; that drops
// the promoted pin's BackupPath, as before U17 (known follow-up: keep
// proposals apart from the running pin instead of in the same record).
func overwriteHold(existing store.PinRecord, u Update) string {
	if existing.CanaryState == store.CanaryActive {
		return "an active canary exists for this key; promote or roll it back first"
	}
	// A captured pin (written into the compose file by capture, not a
	// reconcile proposal) still carries its rollback data; a proposal must not
	// replace it and silently drop that data.
	if !existing.Proposed && existing.CanaryState == store.CanaryCandidate && existing.BackupPath != "" {
		return "a captured pin with rollback data exists for this key; resolve it (canary start and promote, or roll back) first"
	}
	if u.NewTag && !(existing.Proposed && existing.CanaryState == store.CanaryCandidate) {
		return "the current pin must be promoted or cleared first: a new tag does not replace it"
	}
	return ""
}

func (r *Reconciler) audit(action, key string, rec store.PinRecord, detail string) {
	if r.Audit == nil {
		return
	}
	r.Audit.Audit(store.AuditEvent{
		Time:      r.now().UTC(),
		Action:    action,
		Container: key,
		Image:     rec.Ref + "@" + rec.IndexDigest,
		Digest:    rec.IndexDigest,
		Detail:    detail,
	})
}

// maxChangelogText bounds the changelog excerpt kept on a pin record.
const maxChangelogText = 500

// BuildReview turns a trust-gate verdict (plus the caller's changelog data)
// into the review pre-filled on a candidate pin. Anything the verdict did not
// establish is recorded as "unknown" / "not checked" / "not scanned", never as
// clean. Error text is deliberately not copied (it can carry paths/hosts).
func BuildReview(v verify.Verdict, u Update, at time.Time) *store.PinReview {
	rv := &store.PinReview{
		Decision: string(v.Decision),
		GatedAt:  at.UTC().Format(time.RFC3339),
	}
	switch {
	case !v.Signature.Evaluated:
		rv.Signature = store.ReviewSignatureNotChecked
	case v.Signature.Err != nil:
		rv.Signature = store.ReviewSignatureUnknown
		rv.SignatureDetail = "verification could not be completed"
	case v.Signature.Verified:
		rv.Signature = store.ReviewSignatureVerified
		rv.SignatureDetail = v.Signature.Identity
	default:
		rv.Signature = store.ReviewSignatureUnverified
		rv.SignatureDetail = v.Signature.Detail
	}
	switch {
	case !v.Vuln.Evaluated:
		rv.Scan = store.ReviewScanNotScanned
	case v.Vuln.Err != nil:
		rv.Scan = store.ReviewScanUnknown
	case len(v.Vuln.Blocking) > 0:
		rv.Scan = store.ReviewScanVulnerable
		rv.BlockingVulns = len(v.Vuln.Blocking)
		rv.HighestSeverity = v.Vuln.Highest.String()
	default:
		rv.Scan = store.ReviewScanClean
		rv.BlockThreshold = v.Vuln.Threshold.String()
		rv.BelowThreshold = v.Vuln.BelowThreshold
	}
	if url := strings.TrimSpace(u.ReleaseURL); strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://") {
		rv.Changelog = url
	}
	if txt := strings.TrimSpace(u.Changelog); txt != "" {
		if r := []rune(txt); len(r) > maxChangelogText {
			txt = string(r[:maxChangelogText]) + "..."
		}
		rv.ChangelogText = txt
	}
	return rv
}
