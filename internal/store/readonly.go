package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// ScanIDs returns the IDs of the retained scans, newest first. It reads no
// record, so a damaged one does not hide the others.
func (r *ReadOnly) ScanIDs() ([]string, error) {
	files, err := r.s.listHistoryFiles()
	if err != nil {
		return nil, err
	}
	for i, f := range files {
		files[i] = strings.TrimSuffix(strings.TrimPrefix(f, historyFilePrefix), historyFileSuffix)
	}
	return files, nil
}

// GetScan is Store.GetScan.
func (r *ReadOnly) GetScan(id string) (*ScanRecord, error) { return r.s.GetScan(id) }

// ListApprovals is Store.ListApprovals, except that an empty file is an
// error: bulwark never writes one, so it is damage and not "no decisions".
func (r *ReadOnly) ListApprovals() ([]ApprovalRecord, error) {
	if fi, err := os.Stat(r.s.approvalsPath()); err == nil && fi.Size() == 0 {
		return nil, errors.New("store: approvals file is empty")
	}
	return r.s.ListApprovals()
}

// AuditTail is the newest part of the audit log.
type AuditTail struct {
	Events  []AuditEvent // newest first
	Damaged int          // lines that could not be read
	Partial bool         // older events exist and were not read
}

// TailAudit reads at most the last maxBytes of the audit log. The log is
// never rotated by bulwark, so a reader that serves requests must not load
// all of it as Store.ReadAudit does.
func (r *ReadOnly) TailAudit(maxBytes int64) (AuditTail, error) {
	var t AuditTail
	f, err := os.Open(r.s.auditPath())
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, fmt.Errorf("store: open audit log: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return t, fmt.Errorf("store: stat audit log: %w", err)
	}
	start := max(fi.Size()-maxBytes, 0)
	data, err := io.ReadAll(io.NewSectionReader(f, start, fi.Size()-start))
	if err != nil {
		return t, fmt.Errorf("store: read audit log: %w", err)
	}
	if start > 0 { // the first line is most likely cut
		t.Partial = true
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	// Without its newline the last line may still be being written.
	data = data[:bytes.LastIndexByte(data, '\n')+1]
	for line := range bytes.Lines(data) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		var e AuditEvent
		if json.Unmarshal(line, &e) != nil {
			t.Damaged++
			continue
		}
		t.Events = append(t.Events, e)
	}
	slices.Reverse(t.Events)
	return t, nil
}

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
