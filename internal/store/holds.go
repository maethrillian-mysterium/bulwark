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
// block, snapshot hold, unusable labels, a failed or refused update, a
// stack-skip: any hold that keeps its compose project or its
// bulwark.depends-on dependents from moving) is remembered here, together
// with why. Crash loops are held live and not recorded. When that container's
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
	// required. A record matches a container with the same ID, or the same
	// name in the same compose project, so a recreated container (new ID,
	// same name) keeps its hold.
	ContainerID    string `json:"container_id,omitempty"`
	ContainerName  string `json:"container_name"`
	ComposeProject string `json:"compose_project,omitempty"`
	RegistryDigest string `json:"registry_digest,omitempty"`
	// Kind names the hold's source (the apply phase's own vocabulary), so a
	// reader can tell a hold that depends on the registry scan from one the
	// current cycle re-checked without it.
	Kind   string    `json:"kind,omitempty"`
	Reason string    `json:"reason"`
	HeldAt time.Time `json:"held_at"`
}

// StackHoldRef names a container whose hold is cleared.
type StackHoldRef struct {
	ContainerID    string
	ContainerName  string
	ComposeProject string
}

// Matches reports whether r is the hold of the container with the given ID,
// or with the given name in the same compose project ("" for none). A
// container recreated under its name keeps its hold; an unrelated container
// that reuses the name in another project does not inherit it.
func (r StackHoldRecord) Matches(id, name, project string) bool {
	return (id != "" && r.ContainerID == id) || (name != "" && r.ContainerName == name && r.ComposeProject == project)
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
// load-modify-write: every record matching a cleared container and held
// before clearBefore (when the evaluation started) is removed, so a newer
// hold written by another process meanwhile survives; then every held
// container's record replaces any record matching it. A container not named
// in either keeps its record. A nil receiver is a no-op.
//
// The read is fail closed: an unreadable or damaged file is an error and is
// NOT overwritten (overwriting would silently drop the holds it holds).
func (s *Store) UpdateStackHolds(held []StackHoldRecord, cleared []StackHoldRef, clearBefore time.Time) error {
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
	entries = ApplyStackHolds(entries, held, cleared, clearBefore)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].HeldAt.After(entries[j].HeldAt) })
	data, err := json.MarshalIndent(stackHoldsFile{Version: stackHoldsSchemaVersion, Entries: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode stack holds: %w", err)
	}
	return writeAtomic(s.holdsPath(), data, 0o600)
}

// ApplyStackHolds is UpdateStackHolds' merge on an in-memory list (also used
// by the apply phase's in-process backstop). It returns the new list.
func ApplyStackHolds(entries, held []StackHoldRecord, cleared []StackHoldRef, clearBefore time.Time) []StackHoldRecord {
	out := append([]StackHoldRecord(nil), entries...)
	drop := func(id, name, project string, onlyBefore time.Time) {
		kept := out[:0]
		for _, e := range out {
			if e.Matches(id, name, project) && (onlyBefore.IsZero() || e.HeldAt.Before(onlyBefore)) {
				continue
			}
			kept = append(kept, e)
		}
		out = kept
	}
	for _, c := range cleared {
		if c.ContainerID == "" && c.ContainerName == "" {
			continue
		}
		if clearBefore.IsZero() {
			continue // no evaluation time: nothing can be shown older, keep it
		}
		drop(c.ContainerID, c.ContainerName, c.ComposeProject, clearBefore)
	}
	for _, h := range held {
		drop(h.ContainerID, h.ContainerName, h.ComposeProject, time.Time{})
		if h.HeldAt.IsZero() {
			h.HeldAt = time.Now().UTC()
		}
		out = append(out, h)
	}
	return out
}

// StackHoldsForContainer returns every hold recorded for the container with
// the given ID, or name in the given compose project, newest first. A non-nil
// error means the state is UNKNOWN; callers must hold. A nil receiver
// returns (nil, nil).
func (s *Store) StackHoldsForContainer(id, name, project string) ([]StackHoldRecord, error) {
	if s == nil || (id == "" && name == "") {
		return nil, nil
	}
	entries, err := s.loadHolds()
	if err != nil {
		return nil, err
	}
	var out []StackHoldRecord
	for _, e := range entries {
		if e.Matches(id, name, project) {
			out = append(out, e)
		}
	}
	return out, nil
}
