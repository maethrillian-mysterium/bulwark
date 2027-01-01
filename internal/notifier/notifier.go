// Package notifier dispatches Bulwark events to external channels (Slack,
// Discord, generic webhooks). The package is intentionally side-effect-only —
// it has no notion of update history, deduplication, or persistence. Those
// concerns belong upstream (or to a future SQLite store).
//
// Channels are independent: a failing webhook never blocks the others, and
// each channel may filter events by minimum risk level.
package notifier

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Event is the payload exchanged with notifiers. It collects everything a
// channel implementation might want to render — fields are populated only
// when known, so consumers should test for emptiness before formatting.
type Event struct {
	// Container is the human-readable container name (no leading slash).
	Container string
	// ContainerID is the stable Docker ID. Used as the dedup / approval
	// key — names are not stable across Compose recreates, IDs are.
	// Empty when the event is synthesised by `bulwark notify-test` or
	// when the source pipeline didn't have an ID handy.
	ContainerID string
	// MonitorOnly marks a container labelled bulwark.monitor-only: its
	// updates are reported but never applied, so an approval cannot silence
	// the alert.
	MonitorOnly    bool
	Image          string
	ComposeProject string
	Risk           types.RiskLevel
	Action         types.UpdateAction
	From           string
	To             string
	Kind           types.ChangeKind
	Confidence     types.Confidence
	Rationale      string
	ReleaseURL     string
	Changelog      string
	NotesSource    string
	LocalDigest    string
	RegistryDigest string
	Timestamp      time.Time
	// Synthetic identifies a test event sent via `bulwark notify-test`.
	// Implementations should make it visually distinct so the recipient
	// knows it isn't a real alert.
	Synthetic bool

	// OnlyChannels, when non-empty, names the channels (Notifier.Name) that
	// still miss this alert: it is a retry, and the others already have it.
	OnlyChannels []string

	// Security, when non-nil, is the security-urgency verdict for this
	// update (which CVEs it closes + how urgent). Surfaced in alerts.
	Security *types.SecurityAssessment
}

// Notifier is the contract every channel implementation satisfies. The
// contract is "deliver these events, or don't" — channels handle their own
// formatting, batching, and HTTP errors.
type Notifier interface {
	// Name is a stable, log-friendly channel identifier. Never include
	// secrets (e.g. webhook URLs) in the name — it appears in user-visible
	// error messages.
	Name() string

	// MinLevel returns the lowest risk level this channel cares about.
	// Events below this threshold are filtered out by the Dispatcher
	// before Notify is called.
	MinLevel() types.RiskLevel

	// Notify delivers a batch of events. Implementations may choose to
	// emit one HTTP call per event or a single digest message — that's
	// an implementation detail.
	//
	// Synthetic events (Event.Synthetic == true) must always be sent
	// regardless of any internal filtering, so `notify-test` is reliable.
	Notify(ctx context.Context, events []Event) error
}

// DispatchResult carries the per-channel outcome of a Dispatcher.Dispatch call.
type DispatchResult struct {
	Notifier string
	Sent     int   // number of events forwarded after filtering
	Skipped  int   // number filtered out by MinLevel
	Err      error // non-nil if the channel returned a transport error

	// Delivered and Undelivered are indexes into the dispatched events. An
	// event the channel filtered out is in neither.
	Delivered   []int
	Undelivered []int
}

// Ok reports whether this channel's dispatch succeeded.
func (r DispatchResult) Ok() bool { return r.Err == nil }

// Dispatcher fans events out to a set of registered notifiers. It is safe
// for concurrent use, though each Dispatch call serialises its own work.
type Dispatcher struct {
	notifiers []Notifier
	logger    *slog.Logger
	timeout   time.Duration
}

// NewDispatcher returns a Dispatcher backed by the given notifiers. logger
// may be nil — events are not logged in that case. timeout caps the per-
// channel HTTP budget; pass zero to keep each channel's own client default.
func NewDispatcher(notifiers []Notifier, logger *slog.Logger, timeout time.Duration) *Dispatcher {
	return &Dispatcher{notifiers: notifiers, logger: logger, timeout: timeout}
}

// Notifiers returns the registered notifiers (read-only — do not mutate).
func (d *Dispatcher) Notifiers() []Notifier { return d.notifiers }

// Dispatch routes events to every registered notifier in parallel. The
// returned slice has one entry per notifier in registration order. A nil
// or empty events slice yields a result per notifier with Sent=0; this is
// useful as a no-op probe.
//
// Synthetic events bypass the MinLevel filter so test events are always
// delivered regardless of channel thresholds.
func (d *Dispatcher) Dispatch(ctx context.Context, events []Event) []DispatchResult {
	if d == nil || len(d.notifiers) == 0 {
		return nil
	}
	results := make([]DispatchResult, len(d.notifiers))
	var wg sync.WaitGroup
	for i, n := range d.notifiers {
		i, n := i, n
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = d.dispatchOne(ctx, n, events)
		}()
	}
	wg.Wait()
	return results
}

func (d *Dispatcher) dispatchOne(ctx context.Context, n Notifier, events []Event) DispatchResult {
	r := DispatchResult{Notifier: n.Name()}
	min := n.MinLevel()
	// Alarms go in their own call ahead of the rest, so that a channel that
	// sends one message per call (email) does not bury a rollback in a list.
	var alarms, routine []int
	for i, e := range events {
		if len(e.OnlyChannels) > 0 && !slices.Contains(e.OnlyChannels, n.Name()) {
			continue
		}
		if e.Synthetic {
			routine = append(routine, i)
			continue
		}
		// Failure-class events (rollback, failed apply, trust-gate block)
		// are alarms: they bypass the channel's min_level so a SAFE update
		// that goes wrong still reaches a review/breaking-only channel.
		if e.Risk < min && !e.IsFailure() {
			r.Skipped++
			continue
		}
		if e.IsFailure() {
			alarms = append(alarms, i)
		} else {
			routine = append(routine, i)
		}
	}
	r.Sent = len(alarms) + len(routine)
	if r.Sent == 0 {
		return r
	}

	callCtx := ctx
	if d.timeout > 0 {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	var errs []error
	for _, idx := range [][]int{alarms, routine} {
		if len(idx) == 0 {
			continue
		}
		batch := make([]Event, len(idx))
		for j, i := range idx {
			batch[j] = events[i]
		}
		err := n.Notify(callCtx, batch)
		if err != nil {
			errs = append(errs, err)
		}
		var partial *DeliveryError
		isPartial := errors.As(err, &partial)
		for j, i := range idx {
			if err != nil && (!isPartial || slices.Contains(partial.Failed, j)) {
				r.Undelivered = append(r.Undelivered, i)
			} else {
				r.Delivered = append(r.Delivered, i)
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		r.Err = err
		if d.logger != nil {
			// We log the error message but never any URL the channel might
			// have included — it's the implementation's responsibility to
			// keep secrets out of returned errors.
			d.logger.Warn("notifier failed", "channel", n.Name(), "err", err)
		}
		return r
	}
	if d.logger != nil {
		d.logger.Info("notifier dispatched", "channel", n.Name(), "events", r.Sent)
	}
	return r
}

// ErrEmptyURL is returned by webhook constructors when the URL is missing.
// Channels should refuse to construct rather than silently skipping later.
var ErrEmptyURL = errors.New("notifier: webhook URL is required")

// titleFor renders the headline for an event suitable for any channel's
// "subject" field. Centralised so all channels phrase the same situation
// the same way.
func titleFor(e Event) string {
	prefix := "Update available"
	switch e.Risk {
	case types.RiskBreaking:
		prefix = "BREAKING update blocked"
	case types.RiskReview:
		prefix = "Review needed"
	case types.RiskSafe:
		prefix = "Update available"
	}
	switch e.Action {
	case types.ActionAutoUpdated:
		prefix = "Auto-updated"
	case types.ActionRolledBack:
		prefix = "ROLLBACK"
	case types.ActionBlocked:
		// ActionBlocked is also used for the BREAKING risk class (from
		// scan); only that case is a "BREAKING update". A SAFE/REVIEW
		// update held by the deploy-time trust gate is not BREAKING.
		if e.Risk == types.RiskBreaking {
			prefix = "BREAKING update blocked"
		} else {
			prefix = "Update held, not applied"
		}
	case types.ActionFailed:
		prefix = "Update FAILED"
	case types.ActionNeedsReview:
		prefix = "Review needed"
	case types.ActionStackSkipped:
		prefix = "Stack-skipped"
	}
	if e.Security != nil && e.Security.Urgency == types.UrgencyUrgent {
		prefix = "[SECURITY] " + prefix
	}
	if e.Synthetic {
		prefix = "[test] " + prefix
	}
	return fmt.Sprintf("%s: %s", prefix, e.Container)
}

// IsFailure reports whether e is a failure-class event: an update that was
// rolled back, an apply that failed without rolling back, or an update held
// by the deploy-time verify/trust gate. These are alarms and must always
// reach every channel: they bypass min_level, the approval filter and the
// digest buffer. Rollbacks and failed applies also bypass dedup; trust-gate
// blocks are instead deduped once per TTL under their own key (so a held
// update alarms once, not on every scan). This is the single predicate for
// that policy.
//
// ActionBlocked also appears for BREAKING-risk scan events (a classification,
// not a failure; BREAKING already passes every min_level and is deduped like
// any pending update). The trust gate only ever holds apply-eligible
// (SAFE or approved REVIEW) updates, so Blocked below BREAKING is a gate hold.
func (e Event) IsFailure() bool {
	switch e.Action {
	case types.ActionRolledBack, types.ActionFailed:
		return true
	case types.ActionBlocked:
		return e.Risk != types.RiskBreaking
	}
	return false
}

// FailureReason renders err as a short single-line string safe to embed in a
// notification body: URL credentials and common secret-bearing key=value
// pairs are masked, whitespace is collapsed and the result is truncated.
func FailureReason(err error) string {
	if err == nil {
		return ""
	}
	// Header lines are masked to end of line before whitespace is collapsed.
	s := secretHeaderRe.ReplaceAllString(err.Error(), "${1}: ***")
	s = strings.Join(strings.Fields(s), " ")
	s = urlUserinfoRe.ReplaceAllString(s, "${1}***@")
	s = authSchemeRe.ReplaceAllString(s, "${1} ***")
	s = secretPairRe.ReplaceAllString(s, "${1}***")
	s = bareTokenRe.ReplaceAllString(s, "${1}***")
	s = bareTokenColonRe.ReplaceAllString(s, "${1}***")
	s = secretFlagRe.ReplaceAllString(s, "${1}${2} ***")
	s = secretQueryRe.ReplaceAllString(s, "${1}***")
	const maxLen = 300
	if len(s) > maxLen {
		cut := maxLen
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// alertRisk is the risk used for colour/priority styling: a failure-class
// event always styles as BREAKING (the alert level) regardless of its risk.
func (e Event) alertRisk() types.RiskLevel {
	if e.IsFailure() {
		return types.RiskBreaking
	}
	return e.Risk
}

var (
	// Userinfo runs greedily to the last "@" before the host's first "/", so
	// a password containing "@" does not leak its tail.
	urlUserinfoRe = regexp.MustCompile(`(://)[^/\s]*@`)
	authSchemeRe  = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s"',&]+`)
	// Credential-bearing headers: everything to end of line is masked,
	// since values may contain spaces, commas and quotes (Digest, cookies).
	secretHeaderRe = regexp.MustCompile(`(?im)\b(proxy-authorization|authorization|set-cookie|cookie|x-registry-auth)[ \t]*:.*$`)
	// An explicitly named secret key (or an env-style *_TOKEN name) followed
	// by ":" or "=", optionally quoted with " or '; the value runs to the
	// next whitespace, quote, "&" or ",". Bare "auth", "key" and "pass" are
	// deliberately absent: they over-mask diagnostics.
	secretPairRe = regexp.MustCompile(`(?i)([\w-]*(?:secret|password|passwd|pwd|identity[_-]?token|passphrase|api[_-]?key|access[_-]?key|private[_-]?key|signature|credentials?|[_-]token)[\w-]*["']?\s*[:=]\s*["']?)[^\s"',&]+`)
	// A bare "token" key: "=" always; ":" only when the value is attached,
	// quoted, or (below) token-like, so "oauth token: unexpected status"
	// survives.
	bareTokenRe      = regexp.MustCompile(`(?i)(\btoken["']?\s*=\s*["']?|\btoken["']?:\s*["']|\btoken["']?:)[^\s"',&]+`)
	bareTokenColonRe = regexp.MustCompile(`(?i)(\btoken["']?:\s+)(?:[\w.~+/=-]*\d[\w.~+/=-]*|[\w.~+/=-]{16,})`)
	// Signed-URL query parameters (Azure SAS "sig", OAuth "code").
	secretQueryRe = regexp.MustCompile(`(?i)([?&](?:sig|code|key)=)[^&\s"']+`)
	// "docker login -p X", "--password X", "password X".
	secretFlagRe = regexp.MustCompile(`(?i)(^|\s)(-p|--password|--passwd|password)\s+[^\s"',&]+`)
)

// SecurityLine returns a one-line security-urgency summary for rendering,
// or "" when there is no security signal on this event.
func (e Event) SecurityLine() string {
	if e.Security == nil {
		return ""
	}
	return e.Security.Summary()
}
