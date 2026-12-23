package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

// Phase is how far an in-flight update got. It is written to the journal
// before each step that changes a container, so a process that dies part
// way leaves a record of what it may have left behind.
type Phase string

const (
	// PhaseStopping: the old container is about to be stopped, have its
	// restart policy cleared and be renamed to its preserved name. Any of
	// those may have happened. No new container exists.
	PhaseStopping Phase = "stopping"
	// PhaseRecreating: the old container is stopped under its preserved
	// name. A new container may have been created (NewID, once the create
	// returned) but has never been started, so the data is untouched since
	// the snapshot.
	PhaseRecreating Phase = "recreating"
	// PhaseStarted: the new container NewID has been started and may have
	// written to the data.
	PhaseStarted Phase = "started"
	// PhaseRepointing: the new container passed its health check and its
	// shared-network dependents (Dependents) are being recreated against
	// it. Each may be on the old parent, the new one, or between the two,
	// so recovery leaves this to a human.
	PhaseRepointing Phase = "repointing"
	// PhaseHealthy: the new container passed its health check; only the
	// removal of the old container and the snapshot remain.
	PhaseHealthy Phase = "healthy"
)

// JournalEntry records one update in flight. It is keyed by OldID.
type JournalEntry struct {
	Container string `json:"container"` // original name, without the leading slash
	OldID     string `json:"old_id"`
	NewID     string `json:"new_id,omitempty"`
	OldImage  string `json:"old_image,omitempty"`
	// OldImageID is the image ID (not the reference) the old container ran;
	// recovery pins it when it leaves the snapshot on disk.
	OldImageID string `json:"old_image_id,omitempty"`
	NewImage   string `json:"new_image,omitempty"`
	SnapshotID string `json:"snapshot_id,omitempty"`
	// SnapshotTarget is what was snapshotted; SnapshotInferred is true when
	// it was auto-inferred from the binds and must be re-checked for
	// sharing before a restore.
	SnapshotTarget   string `json:"snapshot_target,omitempty"`
	SnapshotInferred bool   `json:"snapshot_inferred,omitempty"`
	// RestartPolicy is the old container's policy before the update
	// cleared it; recovery puts it back when it starts the old container.
	RestartPolicy docker.RestartPolicy `json:"restart_policy"`
	Phase         Phase                `json:"phase"`
	Started       time.Time            `json:"started"`
	// Dependents are the containers sharing the old container's network
	// namespace (network_mode container:/service:). They keep running when
	// it stops, with no network; recovery restarts them once the old
	// container is back (a new namespace), and names them when it leaves
	// the update to a human.
	Dependents []JournalDependent `json:"dependents,omitempty"`
	// HealthTimeout is the update's own bulwark.health.timeout (0 = the
	// default), for the health waits recovery runs after a rollback.
	HealthTimeout time.Duration `json:"health_timeout,omitempty"`
}

// JournalDependent is one shared-network dependent of a journaled update.
type JournalDependent struct {
	Name       string `json:"name"`
	ID         string `json:"id"`
	WasRunning bool   `json:"was_running,omitempty"`
	// HealthTimeout is its own bulwark.health.timeout (0 = the default),
	// for the health check after recovery restarts it.
	HealthTimeout time.Duration `json:"health_timeout,omitempty"`
}

// Journal stores the in-flight update records that startup recovery
// reads. An update that cannot be journaled is not started.
type Journal interface {
	Put(JournalEntry) error
	Delete(oldID string) error
	List() ([]JournalEntry, error)
}

// JournalFileName is the journal's file name inside the data directory.
const JournalFileName = "apply-journal.json"

// FileJournal keeps the journal as one JSON file, replaced atomically
// (write to a temporary file, fsync, rename, fsync the directory) so a
// crash mid-write leaves the previous version intact. Writers are already
// serialised by the apply lock; mu covers the rest.
type FileJournal struct {
	Path string
	mu   sync.Mutex
}

// NewFileJournal returns a journal stored in dir.
func NewFileJournal(dir string) *FileJournal {
	return &FileJournal{Path: filepath.Join(dir, JournalFileName)}
}

// List returns every entry. A missing file is an empty journal; an
// unreadable or corrupt one is an error, because startup recovery must not
// mistake "cannot read the record" for "nothing in flight".
func (j *FileJournal) List() ([]JournalEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.load()
}

// Put inserts or replaces the entry with e.OldID.
func (j *FileJournal) Put(e JournalEntry) error {
	if e.OldID == "" {
		return errors.New("journal: entry has no old container id")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	entries, err := j.load()
	if err != nil {
		return err
	}
	replaced := false
	for i := range entries {
		if entries[i].OldID == e.OldID {
			entries[i] = e
			replaced = true
		}
	}
	if !replaced {
		entries = append(entries, e)
	}
	return j.save(entries)
}

// Delete removes the entry for oldID; a missing entry is not an error.
func (j *FileJournal) Delete(oldID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	entries, err := j.load()
	if err != nil {
		return err
	}
	kept := entries[:0]
	for _, e := range entries {
		if e.OldID != oldID {
			kept = append(kept, e)
		}
	}
	if len(kept) == len(entries) {
		return nil
	}
	return j.save(kept)
}

func (j *FileJournal) load() ([]JournalEntry, error) {
	b, err := os.ReadFile(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("journal: read: %w", err)
	}
	var entries []JournalEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("journal: %s is corrupt: %w", j.Path, err)
	}
	return entries, nil
}

func (j *FileJournal) save(entries []JournalEntry) error {
	if entries == nil {
		entries = []JournalEntry{}
	}
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("journal: encode: %w", err)
	}
	dir := filepath.Dir(j.Path)
	tmp, err := os.CreateTemp(dir, ".apply-journal-*.tmp")
	if err != nil {
		return fmt.Errorf("journal: write: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("journal: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("journal: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("journal: write: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("journal: chmod: %w", err)
	}
	if err := os.Rename(tmpName, j.Path); err != nil {
		return fmt.Errorf("journal: replace: %w", err)
	}
	if d, err := os.Open(filepath.Clean(dir)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
