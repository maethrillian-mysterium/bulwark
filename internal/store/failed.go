package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Failed-apply memory. An update that failed or rolled back must not be
// retried on the next cycle: every retry stops the service, snapshots,
// recreates, fails and restores again. The apply pipeline records each failed
// update here and holds that digest until a human approves it again (an
// approval decided AFTER the failure).
//
// The file lives at <DataDir>/failed-applies.json. Reads fail closed: a file
// that exists but cannot be read or parsed is an error, and the caller holds
// the update rather than treating the state as "never failed".
//
// A hold is keyed by the registry DIGEST: an image that failed or rolled back
// is held for every container that would move onto it, not only the one it
// failed on, and a container that is renamed or recreated under another name
// or ID cannot shed the hold. The container ID and name are kept to report
// where it failed and to find a container's own failures when its scan errors
// and no candidate digest is known (FailedAppliesForContainer).
//
// Writers in different processes (the daemon and `bulwark scan --apply`
// sharing one data dir) serialise on an flock of <DataDir>/failed-applies.lock,
// so neither can drop the other's record. Readers need no lock: the file is
// replaced atomically by rename.

// FailedApplyRecord is the persisted form of one failed update.
type FailedApplyRecord struct {
	// ContainerID and ContainerName identify the container the update failed
	// on. At least one is required; both are recorded when known. Files
	// written before the ID was recorded carry the name only.
	ContainerID    string    `json:"container_id,omitempty"`
	ContainerName  string    `json:"container_name"`
	RegistryDigest string    `json:"registry_digest"`
	Image          string    `json:"image,omitempty"`
	RolledBack     bool      `json:"rolled_back,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	FailedAt       time.Time `json:"failed_at"`
	Attempts       int       `json:"attempts"`
}

// sameContainer reports whether r was recorded for the container with the
// given ID or name (either matching is enough).
func (r FailedApplyRecord) sameContainer(id, name string) bool {
	return (id != "" && r.ContainerID == id) || (name != "" && r.ContainerName == name)
}

const failedSchemaVersion = 1

type failedFile struct {
	Version int                 `json:"version"`
	Entries []FailedApplyRecord `json:"entries"`
}

// failedMu serialises the load-modify-write within one process; the flock
// (lockFailed) serialises it across processes.
var failedMu sync.Mutex

func (s *Store) failedPath() string {
	return filepath.Join(s.DataDir, "failed-applies.json")
}

func (s *Store) failedLockPath() string {
	return filepath.Join(s.DataDir, "failed-applies.lock")
}

// failedLockWait bounds how long a writer waits for another process's lock.
// A stuck holder must not stall the apply cycle: the caller keeps the record
// in memory instead and logs the error.
var failedLockWait = 30 * time.Second

// lockFailed takes an exclusive advisory lock (flock) on the failed-applies
// lock file and returns the function that releases it, waiting at most
// failedLockWait. bulwark ships for Linux only; flock is also available on
// the BSDs and macOS.
func (s *Store) lockFailed() (func(), error) {
	return lockDataFile(s.failedLockPath(), "failed applies")
}

// lockDataFile takes an exclusive flock on the lock file at path (a fixed
// name under the data dir), waiting at most failedLockWait. what names the
// state in errors.
func lockDataFile(path, what string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- fixed name under the data dir
	if err != nil {
		return nil, fmt.Errorf("store: open %s lock: %w", what, err)
	}
	deadline := time.Now().Add(failedLockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file descriptor fits in int
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("store: lock %s: %w", what, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- a file descriptor fits in int
		_ = f.Close()
	}, nil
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
		// Every write replaces the file atomically with a JSON document, so
		// an existing empty file is damage (a crash before the data reached
		// the disk), not "never failed".
		return nil, errors.New("store: failed applies file is empty (damaged); restore it or delete it after review")
	}
	var f failedFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("store: decode failed applies: %w", err)
	}
	return f.Entries, nil
}

// RecordFailedApply remembers that rec's digest failed on rec's container. A
// repeat failure of the same digest on the same container (same ID or same
// name) updates the time and detail and bumps Attempts. A nil receiver is a
// no-op.
func (s *Store) RecordFailedApply(rec FailedApplyRecord) error {
	if s == nil {
		return nil
	}
	if rec.RegistryDigest == "" || (rec.ContainerID == "" && rec.ContainerName == "") {
		return errors.New("store: RecordFailedApply requires RegistryDigest and a ContainerID or ContainerName")
	}
	if rec.FailedAt.IsZero() {
		rec.FailedAt = time.Now().UTC()
	}
	failedMu.Lock()
	defer failedMu.Unlock()
	unlock, err := s.lockFailed()
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := s.loadFailed()
	if err != nil {
		return err
	}
	rec.Attempts = 1
	found := false
	for i, e := range entries {
		if e.RegistryDigest != rec.RegistryDigest || !e.sameContainer(rec.ContainerID, rec.ContainerName) {
			continue
		}
		rec.Attempts = e.Attempts + 1
		if rec.ContainerID == "" {
			rec.ContainerID = e.ContainerID
		}
		if rec.ContainerName == "" {
			rec.ContainerName = e.ContainerName
		}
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

// LookupFailedDigest returns the newest failure record of digest on ANY
// container, or nil when that digest never failed. A non-nil error means the
// state is UNKNOWN (unreadable or corrupt file); callers gating an apply on
// it must hold the update. A nil receiver returns (nil, nil).
func (s *Store) LookupFailedDigest(digest string) (*FailedApplyRecord, error) {
	if s == nil || digest == "" {
		return nil, nil
	}
	entries, err := s.loadFailed()
	if err != nil {
		return nil, err
	}
	var newest *FailedApplyRecord
	for i := range entries {
		e := entries[i]
		if e.RegistryDigest == digest && (newest == nil || e.FailedAt.After(newest.FailedAt)) {
			newest = &e
		}
	}
	return newest, nil
}

// FailedAppliesForContainer returns every failure recorded on the container
// with the given ID or name (either matching is enough), newest first. Errors
// as LookupFailedDigest. A nil receiver returns (nil, nil).
func (s *Store) FailedAppliesForContainer(id, name string) ([]FailedApplyRecord, error) {
	if s == nil || (id == "" && name == "") {
		return nil, nil
	}
	entries, err := s.loadFailed()
	if err != nil {
		return nil, err
	}
	var out []FailedApplyRecord
	for _, e := range entries {
		if e.sameContainer(id, name) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].FailedAt.After(out[j].FailedAt) })
	return out, nil
}
