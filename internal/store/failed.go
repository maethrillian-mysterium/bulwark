package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Failed-apply memory. An update that failed or rolled back must not be
// retried on the next cycle: every retry stops the service, snapshots,
// recreates, fails and restores again. The apply pipeline records each failed
// (container, digest) pair here and holds that digest until a human approves
// it again (an approval decided AFTER the failure).
//
// The file lives at <DataDir>/failed-applies.json. Reads fail closed: a file
// that exists but cannot be read or parsed is an error, and the caller holds
// the update rather than treating the state as "never failed".

// FailedApplyKey identifies one failed update: the container NAME (stable
// across the rollback and across Compose recreates, unlike the container ID)
// and the registry digest that failed.
type FailedApplyKey struct {
	ContainerName  string `json:"container_name"`
	RegistryDigest string `json:"registry_digest"`
}

// FailedApplyRecord is the persisted form of one failed update.
type FailedApplyRecord struct {
	FailedApplyKey
	Image      string    `json:"image,omitempty"`
	RolledBack bool      `json:"rolled_back,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	FailedAt   time.Time `json:"failed_at"`
	Attempts   int       `json:"attempts"`
}

const failedSchemaVersion = 1

type failedFile struct {
	Version int                 `json:"version"`
	Entries []FailedApplyRecord `json:"entries"`
}

// failedMu serialises the load-modify-write of the failed-applies file, so two
// overlapping cycles in one process cannot drop each other's record.
var failedMu sync.Mutex

func (s *Store) failedPath() string {
	return filepath.Join(s.DataDir, "failed-applies.json")
}

func (s *Store) loadFailed() ([]FailedApplyRecord, error) {
	data, err := os.ReadFile(s.failedPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: read failed applies: %w", err)
	}
	if len(data) == 0 {
		return nil, nil
	}
	var f failedFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("store: decode failed applies: %w", err)
	}
	return f.Entries, nil
}

// RecordFailedApply remembers that rec's (container, digest) failed. A repeat
// failure of the same pair updates the time and detail and bumps Attempts.
// A nil receiver is a no-op.
func (s *Store) RecordFailedApply(rec FailedApplyRecord) error {
	if s == nil {
		return nil
	}
	if rec.ContainerName == "" || rec.RegistryDigest == "" {
		return errors.New("store: RecordFailedApply requires ContainerName and RegistryDigest")
	}
	if rec.FailedAt.IsZero() {
		rec.FailedAt = time.Now().UTC()
	}
	failedMu.Lock()
	defer failedMu.Unlock()
	entries, err := s.loadFailed()
	if err != nil {
		return err
	}
	rec.Attempts = 1
	found := false
	for i, e := range entries {
		if e.FailedApplyKey != rec.FailedApplyKey {
			continue
		}
		rec.Attempts = e.Attempts + 1
		entries[i] = rec
		found = true
		break
	}
	if !found {
		entries = append(entries, rec)
	}
	// Newest first. No cap: dropping a record would let a held digest
	// re-apply without a re-approval (fail open). Failures are rare, so the
	// file stays small.
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].FailedAt.After(entries[j].FailedAt) })
	data, err := json.MarshalIndent(failedFile{Version: failedSchemaVersion, Entries: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode failed applies: %w", err)
	}
	return writeAtomic(s.failedPath(), data, 0o600)
}

// LookupFailedApply returns the failure record for key, or nil when that
// (container, digest) never failed. A non-nil error means the state is
// UNKNOWN (unreadable or corrupt file); callers gating an apply on it must
// hold the update. A nil receiver returns (nil, nil).
func (s *Store) LookupFailedApply(key FailedApplyKey) (*FailedApplyRecord, error) {
	if s == nil {
		return nil, nil
	}
	entries, err := s.loadFailed()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.FailedApplyKey == key {
			rec := e
			return &rec, nil
		}
	}
	return nil, nil
}
