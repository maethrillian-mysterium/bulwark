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

// Stack-hold memory. A container that the apply phase HOLDS (trust-gate
// block, snapshot hold, unusable labels, a failed update, crash-looping, any
// hold that keeps its compose project and its bulwark.depends-on dependents
// from moving) is remembered here, together with why. When that container's
// scan errors on a later cycle there is no candidate to evaluate, so the
// apply phase cannot tell whether it would still be held; it reads this
// memory and keeps holding (fail closed). A check that cannot run never
// releases a hold: only a cycle that evaluates the container again (its scan
// succeeded) and does not hold it clears the record.
//
// The file lives at <DataDir>/stack-holds.json. Reads fail closed: a file
// that exists but cannot be read or parsed is an error, and the caller holds.
// Writers in different processes (the daemon and `bulwark scan --apply`
// sharing one data dir) serialise on an flock of <DataDir>/stack-holds.lock.
// Readers need no lock: the file is replaced atomically by rename.

// StackHoldRecord is the persisted form of one held container.
type StackHoldRecord struct {
	// ContainerID and ContainerName identify the container; at least one is
	// required. A record matches a container with the same ID OR the same
	// name, so a recreated container (new ID, same name) keeps its hold.
	ContainerID    string    `json:"container_id,omitempty"`
	ContainerName  string    `json:"container_name"`
	ComposeProject string    `json:"compose_project,omitempty"`
	RegistryDigest string    `json:"registry_digest,omitempty"`
	Reason         string    `json:"reason"`
	HeldAt         time.Time `json:"held_at"`
}

// StackHoldRef names a container whose hold is cleared.
type StackHoldRef struct {
	ContainerID   string
	ContainerName string
}

func (r StackHoldRecord) matches(id, name string) bool {
	return (id != "" && r.ContainerID == id) || (name != "" && r.ContainerName == name)
}

const stackHoldsSchemaVersion = 1

type stackHoldsFile struct {
	Version int               `json:"version"`
	Entries []StackHoldRecord `json:"entries"`
}

// holdsMu serialises the load-modify-write within one process; the flock
// serialises it across processes.
var holdsMu sync.Mutex

func (s *Store) holdsPath() string     { return filepath.Join(s.DataDir, "stack-holds.json") }
func (s *Store) holdsLockPath() string { return filepath.Join(s.DataDir, "stack-holds.lock") }

func (s *Store) loadHolds() ([]StackHoldRecord, error) {
	data, err := os.ReadFile(s.holdsPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: read stack holds: %w", err)
	}
	if len(data) == 0 {
		// Every write replaces the file atomically with a JSON document, so
		// an existing empty file is damage, not "nothing held".
		return nil, errors.New("store: stack holds file is empty (damaged); restore it or delete it after review")
	}
	var f stackHoldsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("store: decode stack holds: %w", err)
	}
	if f.Version != stackHoldsSchemaVersion {
		return nil, fmt.Errorf("store: stack holds file has unsupported version %d", f.Version)
	}
	return f.Entries, nil
}

// UpdateStackHolds applies one apply phase's evaluation in a single
// load-modify-write: every record matching a cleared container is removed,
// then every held container's record replaces any record matching it. A
// container not named in either keeps its record. A nil receiver is a no-op.
//
// The read is fail closed: an unreadable or damaged file is an error and is
// NOT overwritten (overwriting would silently drop the holds it holds).
func (s *Store) UpdateStackHolds(held []StackHoldRecord, cleared []StackHoldRef) error {
	if s == nil {
		return nil
	}
	for _, h := range held {
		if h.ContainerID == "" && h.ContainerName == "" {
			return errors.New("store: UpdateStackHolds requires a ContainerID or ContainerName for every hold")
		}
	}
	holdsMu.Lock()
	defer holdsMu.Unlock()
	unlock, err := lockDataFile(s.holdsLockPath(), "stack holds")
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := s.loadHolds()
	if err != nil {
		return err
	}
	drop := func(id, name string) {
		kept := entries[:0]
		for _, e := range entries {
			if !e.matches(id, name) {
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	for _, c := range cleared {
		if c.ContainerID == "" && c.ContainerName == "" {
			continue
		}
		drop(c.ContainerID, c.ContainerName)
	}
	for _, h := range held {
		drop(h.ContainerID, h.ContainerName)
		if h.HeldAt.IsZero() {
			h.HeldAt = time.Now().UTC()
		}
		entries = append(entries, h)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].HeldAt.After(entries[j].HeldAt) })
	data, err := json.MarshalIndent(stackHoldsFile{Version: stackHoldsSchemaVersion, Entries: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode stack holds: %w", err)
	}
	return writeAtomic(s.holdsPath(), data, 0o600)
}

// StackHoldsForContainer returns every hold recorded for the container with
// the given ID or name (either matching is enough), newest first. A non-nil
// error means the state is UNKNOWN; callers must hold. A nil receiver
// returns (nil, nil).
func (s *Store) StackHoldsForContainer(id, name string) ([]StackHoldRecord, error) {
	if s == nil || (id == "" && name == "") {
		return nil, nil
	}
	entries, err := s.loadHolds()
	if err != nil {
		return nil, err
	}
	var out []StackHoldRecord
	for _, e := range entries {
		if e.matches(id, name) {
			out = append(out, e)
		}
	}
	return out, nil
}
