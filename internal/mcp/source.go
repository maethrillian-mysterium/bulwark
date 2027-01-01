package mcp

import (
	"context"
	"errors"
	"time"
)

// Source supplies the data behind the tools. Every method reads; the
// interface deliberately has no way to approve, pin, apply or override
// anything, so a tool cannot be written that does.
type Source interface {
	// Latest returns the newest recorded scan, or ErrNotFound when there is
	// none yet.
	Latest(ctx context.Context) (*Scan, error)
	// Scan returns the recorded scan with the given ID, or ErrNotFound.
	Scan(ctx context.Context, id string) (*Scan, error)
	// Scans returns one page of the recorded scans, newest first and without
	// their entries, and how many there are in all.
	Scans(ctx context.Context, offset, limit int) ([]Scan, int, error)
	// Decisions returns every recorded human decision.
	Decisions(ctx context.Context) ([]Decision, error)
	// Holds returns the recorded apply holds of one container.
	Holds(ctx context.Context, e Entry) ([]Hold, error)
	// Failure returns the newest failed apply of a digest, or nil.
	Failure(ctx context.Context, digest string) (*Failure, error)
	// Audit returns the newest update-related audit events.
	Audit(ctx context.Context) (AuditLog, error)
}

// DryRunner is the optional half of a Source: a scan that records nothing and
// changes nothing. Without one the dry-run tool is not offered.
type DryRunner interface {
	DryRun(ctx context.Context) (*DryRun, error)
}

// ErrNotFound means the requested scan does not exist.
var ErrNotFound = errors.New("mcp: not found")

// UserError carries a message that is safe and useful to show to the agent.
// Any other error is logged and reported to the agent only as an internal
// error, because it may name paths or hosts.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

// Scan is one recorded scan.
type Scan struct {
	ID         string
	StartedAt  time.Time
	FinishedAt time.Time
	Counts     Counts
	Entries    []Entry
	Unreadable bool // the record is damaged; only ID is set
}

// Counts is a scan's summary.
type Counts struct {
	Total    int `json:"total"`
	Pending  int `json:"pending"`
	Safe     int `json:"safe"`
	Review   int `json:"review"`
	Breaking int `json:"breaking"`
	Skipped  int `json:"skipped"`
	Errored  int `json:"errored"`
	// Unknown counts containers whose digest was not known: neither pending
	// nor up to date.
	Unknown int `json:"unknown"`
}

// Entry is one container's result in a scan.
type Entry struct {
	ID              string
	Container       string
	Image           string
	Project         string
	SkipReason      string // non-empty: the container was skipped
	Error           string // non-empty: the image could not be checked
	CurrentDigest   string
	CandidateDigest string
	UpdateAvailable bool
	Risk            string
	Change          string
	Confidence      string
	From, To        string
	Rationale       string
	NotesSource     string
	ReleaseURL      string
	Security        *Security

	// Holds the scanner put on the container.
	LabelProblems []string
	MonitorOnly   bool
	Deferred      string
}

// Security summarises the vulnerabilities an update closes.
type Security struct {
	Urgency        string `json:"urgency"`
	Closed         int    `json:"closed"`
	CriticalClosed int    `json:"critical_closed,omitempty"`
	HighClosed     int    `json:"high_closed,omitempty"`
	// IDs lists at most maxVulnIDs identifiers. The scanner's free-text
	// titles are third-party prose and are left out.
	IDs []string `json:"ids,omitempty"`
}

// Decision is a human's recorded verdict on one digest.
type Decision struct {
	Container string // container name, or ID in records written that way
	Digest    string
	Approved  bool
	DecidedAt time.Time
}

// Hold is one recorded reason the apply phase is holding a container.
type Hold struct {
	Kind   string    `json:"kind,omitempty"`
	Reason string    `json:"reason"`
	HeldAt time.Time `json:"held_at"`
}

// Failure is a failed or rolled-back update.
type Failure struct {
	Container  string    `json:"container"`
	RolledBack bool      `json:"rolled_back"`
	Detail     string    `json:"detail,omitempty"`
	FailedAt   time.Time `json:"failed_at"`
	Attempts   int       `json:"attempts"`
}

// AuditLog is the part of the audit log that was read.
type AuditLog struct {
	Events  []AuditEvent // newest first
	Damaged int          // lines that could not be read
	Partial bool         // older events exist and were not read
}

// ActionApplied is the audit action of an update that bulwark applied.
const ActionApplied = "apply.success"

// AuditEvent is one entry of the audit log as agents see it. Who decided and
// the note they left are for people and are not carried.
type AuditEvent struct {
	Time      time.Time `json:"time"`
	Action    string    `json:"action"`
	Container string    `json:"container,omitempty"`
	Image     string    `json:"image,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	Decision  string    `json:"decision,omitempty"`
	Risk      string    `json:"risk,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// DryRun is the outcome of a scan that recorded nothing.
type DryRun struct {
	StartedAt  time.Time
	FinishedAt time.Time
	Entries    []Entry
	// NextAllowed is when a new dry run may start; until then the same
	// result is served again.
	NextAllowed time.Time
	// Limits says, in words, what this dry run did not check.
	Limits []string
}
