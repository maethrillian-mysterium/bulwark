package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ReadOnly is a view of a data directory that cannot change it. It exists for
// surfaces that must never decide anything (the MCP server): the type has no
// method that records a decision, a pin, a scan or an audit event, so code
// that holds one cannot reach a write by mistake. TestReadOnly_MethodSet pins
// the method set.
type ReadOnly struct {
	s *Store
}

// OpenReadOnly opens an existing data directory for reading. Unlike Open it
// creates nothing, so it works on a read-only mount, and a mistyped path is an
// error rather than a fresh, empty store.
func OpenReadOnly(dataDir string) (*ReadOnly, error) {
	if dataDir == "" {
		return nil, errors.New("store: data directory is required")
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("store: resolve data dir: %w", err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("store: data dir: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("store: data dir %s is not a directory", abs)
	}
	return &ReadOnly{s: &Store{DataDir: abs}}, nil
}

// ListScans is Store.ListScans.
func (r *ReadOnly) ListScans(limit int) ([]ScanRecord, error) { return r.s.ListScans(limit) }

// GetScan is Store.GetScan.
func (r *ReadOnly) GetScan(id string) (*ScanRecord, error) { return r.s.GetScan(id) }

// ListApprovals is Store.ListApprovals.
func (r *ReadOnly) ListApprovals() ([]ApprovalRecord, error) { return r.s.ListApprovals() }

// ReadAudit is Store.ReadAudit.
func (r *ReadOnly) ReadAudit(limit int) ([]AuditEvent, error) { return r.s.ReadAudit(limit) }

// LookupFailedDigest is Store.LookupFailedDigest.
func (r *ReadOnly) LookupFailedDigest(digest string) (*FailedApplyRecord, error) {
	return r.s.LookupFailedDigest(digest)
}

// StackHoldsForContainer is Store.StackHoldsForContainer.
func (r *ReadOnly) StackHoldsForContainer(id, name, project string) ([]StackHoldRecord, error) {
	return r.s.StackHoldsForContainer(id, name, project)
}

// LookupFirstSeen answers what Store.FirstSeen would, without recording
// anything: a digest that was never seen (or is recorded in the future)
// counts as first seen now. It has Store.FirstSeen's signature so a scanner
// can use either.
func (r *ReadOnly) LookupFirstSeen(repository, digest string, now time.Time) (time.Time, error) {
	entries, err := r.s.loadFirstSeen()
	if err != nil {
		return time.Time{}, err
	}
	now = now.UTC()
	for _, e := range entries {
		if e.Repository == repository && e.Digest == digest && !e.FirstSeen.After(now) {
			return e.FirstSeen, nil
		}
	}
	return now, nil
}
