// Package mcpsource feeds the read-only MCP server (internal/mcp) from
// bulwark's data directory and, for the dry run, from a scanner.
//
// It is the only code between the two, so it is held to the same boundary: it
// reads through store.ReadOnly, which has no writing method, and it must not
// import the packages that approve, pin, apply or override (see
// TestImports_NoWritePath).
package mcpsource

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/mcp"
	"github.com/maethrillian-mysterium/bulwark/internal/scanner"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// Records implements mcp.Source over a data directory.
type Records struct {
	Store *store.ReadOnly
}

var _ mcp.Source = Records{}

// Latest implements mcp.Source.
func (r Records) Latest(ctx context.Context) (*mcp.Scan, error) {
	ids, err := r.Store.ScanIDs()
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, mcp.ErrNotFound
	}
	return r.Scan(ctx, ids[0])
}

// Scan implements mcp.Source.
func (r Records) Scan(_ context.Context, id string) (*mcp.Scan, error) {
	if id == "" {
		return nil, mcp.ErrNotFound
	}
	rec, err := r.Store.GetScan(id)
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrInvalidScanID):
		return nil, mcp.ErrNotFound
	case err != nil:
		return nil, err
	}
	out := scanOf(*rec)
	out.ID = id
	out.Entries = make([]mcp.Entry, 0, len(rec.Results))
	for _, res := range rec.Results {
		out.Entries = append(out.Entries, entryOf(res))
	}
	return &out, nil
}

// Scans implements mcp.Source.
func (r Records) Scans(_ context.Context, offset, limit int) ([]mcp.Scan, int, error) {
	ids, err := r.Store.ScanIDs()
	if err != nil {
		return nil, 0, err
	}
	var out []mcp.Scan
	start := min(offset, len(ids)) // before adding: offset can be huge
	for _, id := range ids[start:min(start+limit, len(ids))] {
		rec, err := r.Store.GetScan(id)
		if errors.Is(err, store.ErrNotFound) {
			continue // the daemon pruned it since the listing
		}
		s := mcp.Scan{Unreadable: true}
		if err == nil {
			s = scanOf(*rec)
		}
		s.ID = id
		out = append(out, s)
	}
	return out, len(ids), nil
}

func scanOf(rec store.ScanRecord) mcp.Scan {
	s, unknown := rec.Summary, 0
	for _, r := range rec.Results { // not in summaries written before rc.4
		if r.DigestUnknown() {
			unknown++
		}
	}
	return mcp.Scan{
		ID: rec.ID, StartedAt: rec.StartedAt, FinishedAt: rec.FinishedAt,
		Counts: mcp.Counts{Total: s.Total, Pending: s.Pending, Safe: s.Safe, Review: s.Review, Breaking: s.Breaking, Skipped: s.Skipped, Errored: s.Errored, Unknown: unknown},
	}
}

func entryOf(r store.ScanResultRecord) mcp.Entry {
	e := mcp.Entry{
		ID: r.ContainerID, Container: r.ContainerName, Image: r.Image, Project: r.ComposeProject,
		Error: r.Error, CurrentDigest: r.LocalDigest, CandidateDigest: r.RegistryDigest, UpdateAvailable: r.UpdateAvailable,
		Risk: r.Level.String(), Change: r.Kind.String(), Confidence: r.Confidence.String(),
		From: r.From, To: r.To, Rationale: r.Rationale, NotesSource: r.NotesSource, ReleaseURL: r.ReleaseURL,
		Security: securityOf(r.Security),
	}
	if r.Skipped {
		e.SkipReason = orDefault(r.SkipReason, "skipped")
	}
	// A scan record keeps the scanner's holds only as text wrapped around the
	// rationale. Read them back, so the advice given for a held container is
	// not "approve it". Only the outermost wrappers count: the rationale
	// inside them can quote a publisher's version label.
	// TestEntry_ScannerHoldsSurviveRecording pins the wording against the
	// real scanner.
	const see = "see rationale"
	rest := r.Rationale
	if after, ok := strings.CutPrefix(rest, "DEFERRED by cooldown: "); ok {
		e.Deferred = see
		_, rest, _ = strings.Cut(after, ". (")
	}
	switch {
	case strings.HasPrefix(rest, "HELD from auto-apply, fix container labels or overrides: "):
		// Its text can quote label values, so look no further: a container
		// that is monitor-only as well reads as held for its labels.
		e.LabelProblems = []string{see}
	case strings.HasPrefix(rest, "MONITOR-ONLY (bulwark.monitor-only): "):
		e.MonitorOnly = true
	}
	return e
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func securityOf(a *types.SecurityAssessment) *mcp.Security {
	if a == nil {
		return nil
	}
	s := &mcp.Security{Urgency: a.Urgency.String(), Closed: a.ClosedCount, CriticalClosed: a.CriticalClosed, HighClosed: a.HighClosed}
	for i, v := range a.Closed {
		if i == mcp.VulnIDLimit {
			break
		}
		s.IDs = append(s.IDs, v.ID)
	}
	return s
}

// Decisions implements mcp.Source. The reviewer's name and note stay behind.
func (r Records) Decisions(context.Context) ([]mcp.Decision, error) {
	recs, err := r.Store.ListApprovals()
	if err != nil {
		return nil, err
	}
	var out []mcp.Decision
	for _, a := range recs {
		if a.Decision != store.DecisionApproved && a.Decision != store.DecisionRejected {
			continue
		}
		out = append(out, mcp.Decision{Container: a.ContainerID, Digest: a.RegistryDigest, Approved: a.Decision == store.DecisionApproved, DecidedAt: a.DecidedAt})
	}
	return out, nil
}

// Holds implements mcp.Source.
func (r Records) Holds(_ context.Context, e mcp.Entry) ([]mcp.Hold, error) {
	recs, err := r.Store.StackHoldsForContainer(e.ID, e.Container, e.Project)
	if err != nil {
		return nil, err
	}
	var out []mcp.Hold
	for _, h := range recs {
		out = append(out, mcp.Hold{Kind: h.Kind, Reason: h.Reason, HeldAt: h.HeldAt.UTC()})
	}
	return out, nil
}

// Failure implements mcp.Source.
func (r Records) Failure(_ context.Context, digest string) (*mcp.Failure, error) {
	f, err := r.Store.LookupFailedDigest(digest)
	if err != nil || f == nil {
		return nil, err
	}
	return &mcp.Failure{Container: f.ContainerName, RolledBack: f.RolledBack, Detail: f.Detail, FailedAt: f.FailedAt.UTC(), Attempts: f.Attempts}, nil
}

// auditActions are the audit actions agents may see: what happened to
// updates. Changes to bulwark's own settings and notification channels are
// left out, and so is any action added later until someone lists it here.
var auditActions = map[string]bool{
	store.ActionDecisionRecorded: true,
	store.ActionDecisionForgot:   true,
	store.ActionDecisionsCleared: true,
	store.ActionApplied:          true,
	store.ActionAppliedFailed:    true,
	store.ActionRolledBack:       true,
	store.ActionStackSkipped:     true,
	store.ActionApplyBlocked:     true,
	store.ActionApplyWouldBlock:  true,
	store.ActionApplyBreakGlass:  true,
	store.ActionCanaryStarted:    true,
	store.ActionCanaryPromoted:   true,
	store.ActionCanaryRolledBack: true,
	store.ActionReconcileQueued:  true,
	store.ActionReconcileHeld:    true,
	store.ActionScanRecorded:     true,
}

// auditWindow is how much of the audit log's end is read: some 15,000 events.
const auditWindow = 4 << 20

// Audit implements mcp.Source.
func (r Records) Audit(context.Context) (mcp.AuditLog, error) {
	tail, err := r.Store.TailAudit(auditWindow)
	if err != nil {
		return mcp.AuditLog{}, err
	}
	out := mcp.AuditLog{Damaged: tail.Damaged, Partial: tail.Partial}
	for _, ev := range tail.Events {
		if !auditActions[ev.Action] {
			continue
		}
		a := mcp.AuditEvent{Time: ev.Time.UTC(), Action: ev.Action, Container: ev.Container, Image: ev.Image, Digest: ev.Digest, Detail: ev.Detail}
		if ev.Decision != store.DecisionUnknown {
			a.Decision = ev.Decision.String()
		}
		if ev.Level != types.RiskUnknown {
			a.Risk = ev.Level.String()
		}
		if ev.Action == store.ActionApplyBreakGlass {
			a.Detail = "" // quotes the reason a person wrote
		}
		out.Events = append(out.Events, a)
	}
	return out, nil
}

// ScanFunc runs one scan that records nothing (scanner.Scanner.Scan with
// read-only dependencies).
type ScanFunc func(ctx context.Context) ([]scanner.Result, error)

// Live is Records plus the dry run.
//
// Every dry run spends the same registry quota the daemon scans with, so an
// agent that loops on it could starve the real scans. One result is therefore
// served for a whole Interval, and only one scan runs at a time. The interval
// is kept in memory: a restarted server may scan again at once.
type Live struct {
	Records
	Run      ScanFunc
	Interval time.Duration
	// Timeout bounds one scan; Wait bounds how long one request waits for it
	// (the scan carries on, and a later call gets its result).
	Timeout time.Duration
	Wait    time.Duration
	Limits  []string
	Logger  *slog.Logger
	Now     func() time.Time // nil means time.Now

	mu      sync.Mutex
	last    *mcp.DryRun
	running chan struct{} // closed when the scan in flight ends
	lastErr error
}

var (
	_ mcp.Source    = (*Live)(nil)
	_ mcp.DryRunner = (*Live)(nil)
)

func (l *Live) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// DryRun implements mcp.DryRunner.
func (l *Live) DryRun(ctx context.Context) (*mcp.DryRun, error) {
	l.mu.Lock()
	if l.running == nil && l.last != nil && l.now().Before(l.last.NextAllowed) {
		defer l.mu.Unlock()
		return l.last, l.lastErr
	}
	if l.running == nil {
		l.running = make(chan struct{})
		// Detached from the request: a client that gives up must not leave a
		// half-finished scan behind as the result, nor start another one by
		// asking again.
		go l.scan(context.WithoutCancel(ctx), l.running)
	}
	done := l.running
	l.mu.Unlock()

	t := time.NewTimer(l.Wait)
	defer t.Stop()
	select {
	case <-done:
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.last, l.lastErr
	case <-ctx.Done():
		return nil, &mcp.UserError{Msg: "the request ended before the dry run did"}
	case <-t.C:
		return nil, &mcp.UserError{Msg: "the dry run is still going; call again in a minute for its result"}
	}
}

func (l *Live) scan(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	start := l.now()
	results, err := l.Run(ctx)
	end := l.now()
	out := &mcp.DryRun{StartedAt: start, FinishedAt: end, NextAllowed: end.Add(l.Interval), Limits: l.Limits}
	if err != nil {
		l.Logger.Error("mcp: dry run failed", "err", err)
		err = &mcp.UserError{Msg: "the dry run failed; the reason is in the MCP server's log. It can be tried again after " + out.NextAllowed.UTC().Format(time.RFC3339)}
	}
	for _, r := range results {
		out.Entries = append(out.Entries, liveEntry(r))
	}
	l.mu.Lock()
	l.last, l.lastErr, l.running = out, err, nil
	l.mu.Unlock()
	close(done)
}

func liveEntry(r scanner.Result) mcp.Entry {
	e := mcp.Entry{
		ID: r.Container.ID, Container: r.Container.Name, Image: r.Container.Image, Project: r.Container.ComposeProject(),
		CurrentDigest: r.LocalDigest, CandidateDigest: r.RegistryDigest, UpdateAvailable: r.HasUpdate(),
		NotesSource: r.NotesSource, LabelProblems: r.LabelProblems, MonitorOnly: r.MonitorOnly, Deferred: r.CooldownReason,
	}
	if r.Err != nil {
		e.Error = r.Err.Error()
	}
	if r.Skipped {
		e.SkipReason = orDefault(r.SkipReason, "skipped")
	}
	if a := r.Assessment; a != nil {
		e.Risk, e.Change, e.Confidence = a.Level.String(), a.Delta.Kind.String(), a.Confidence.String()
		e.From, e.To, e.Rationale, e.ReleaseURL = a.Delta.From, a.Delta.To, a.Rationale, a.ReleaseURL
		e.Security = securityOf(a.Security)
	}
	return e
}
