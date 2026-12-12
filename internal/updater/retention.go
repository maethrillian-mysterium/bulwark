package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/ranklancer/bulwark/internal/snapshot"
)

// retentionFile and retentionLock are the names under the data dir.
const (
	retentionFile = "snapshot-retention.json"
	retentionLock = "snapshot-retention.lock"
	// retentionVersion is the on-disk schema version.
	retentionVersion = 1
	// retainedDestroyTimeout bounds each Destroy of a retained snapshot.
	retainedDestroyTimeout = 2 * time.Minute
)

// retainedPruneBudget bounds one whole prune pass (besides the per-destroy
// timeout); records not reached stay for the next cycle. A var so tests can
// shrink it.
var retainedPruneBudget = 5 * time.Minute

// RetainedSnapshot is one pre-update snapshot of a successful update that is
// kept (not destroyed) until the retention policy releases it.
type RetainedSnapshot struct {
	Container  string `json:"container"`
	SnapshotID string `json:"snapshot_id"`
	Backend    string `json:"backend"`
	// Identity is the backend's credential-free target identity (see
	// snapshot.Identifier); empty when the backend has none. A prune never
	// destroys through a backend whose identity differs.
	Identity string `json:"identity,omitempty"`
	// Target is the SnapshotTarget the snapshot was taken of; used to ask
	// the backend whether the snapshot still exists when Destroy fails.
	Target     string    `json:"target,omitempty"`
	RetainedAt time.Time `json:"retained_at"`
}

// RetentionStorer persists the retained-snapshot records.
type RetentionStorer interface {
	Put(RetainedSnapshot) error
	List() ([]RetainedSnapshot, error)
	Remove(backend, snapshotID string) error
}

// RetentionStore is the file-backed RetentionStorer: a JSON file under the
// data dir, written atomically and read-modify-written under an exclusive
// flock on a sibling lock file, so a `run` daemon and a `scan --apply` on
// the same data dir cannot lose each other's records. A corrupt file is an
// error, never a silent reset (a reset would leak the snapshots it listed).
type RetentionStore struct {
	path string
	lock string
}

// NewRetentionStore returns the store rooted at dataDir. It does not touch
// the disk until first use.
func NewRetentionStore(dataDir string) *RetentionStore {
	return &RetentionStore{
		path: filepath.Join(dataDir, retentionFile),
		lock: filepath.Join(dataDir, retentionLock),
	}
}

type retentionDoc struct {
	Version   int                `json:"version"`
	Snapshots []RetainedSnapshot `json:"snapshots"`
}

// Put records a retained snapshot. A record with the same backend and ID is
// replaced.
func (s *RetentionStore) Put(r RetainedSnapshot) error {
	if r.SnapshotID == "" || r.Backend == "" {
		return errors.New("retention: record needs a snapshot id and a backend")
	}
	return s.update(func(d *retentionDoc) {
		d.Snapshots = removeRecord(d.Snapshots, r.Backend, r.SnapshotID)
		d.Snapshots = append(d.Snapshots, r)
	})
}

// Remove deletes the record for (backend, snapshotID); absent is not an error.
func (s *RetentionStore) Remove(backend, snapshotID string) error {
	return s.update(func(d *retentionDoc) {
		d.Snapshots = removeRecord(d.Snapshots, backend, snapshotID)
	})
}

// List returns every record, oldest first.
func (s *RetentionStore) List() ([]RetainedSnapshot, error) {
	var out []RetainedSnapshot
	err := s.locked(func() error {
		d, err := s.read()
		if err != nil {
			return err
		}
		out = d.Snapshots
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].RetainedAt.Before(out[j].RetainedAt) })
	return out, nil
}

func removeRecord(in []RetainedSnapshot, backend, id string) []RetainedSnapshot {
	out := in[:0:0]
	for _, r := range in {
		if r.Backend == backend && r.SnapshotID == id {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *RetentionStore) update(mut func(*retentionDoc)) error {
	return s.locked(func() error {
		d, err := s.read()
		if err != nil {
			return err
		}
		mut(&d)
		return s.write(d)
	})
}

func (s *RetentionStore) locked(fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(s.lock), 0o750); err != nil {
		return fmt.Errorf("retention: create data dir: %w", err)
	}
	f, err := os.OpenFile(s.lock, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- <dataDir>/snapshot-retention.lock, built by NewRetentionStore
	if err != nil {
		return fmt.Errorf("retention: open lock: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits in int
		return fmt.Errorf("retention: lock: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }() // #nosec G115 -- a file descriptor fits in int
	return fn()
}

func (s *RetentionStore) read() (retentionDoc, error) {
	b, err := os.ReadFile(s.path) // #nosec G304 -- <dataDir>/snapshot-retention.json
	if errors.Is(err, fs.ErrNotExist) {
		return retentionDoc{Version: retentionVersion}, nil
	}
	if err != nil {
		return retentionDoc{}, fmt.Errorf("retention: read %s: %w", s.path, err)
	}
	var d retentionDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return retentionDoc{}, fmt.Errorf("retention: %s is corrupt (fix or remove it; retained snapshots are listed in it): %w", s.path, err)
	}
	if d.Version != retentionVersion {
		return retentionDoc{}, fmt.Errorf("retention: %s has unsupported version %d", s.path, d.Version)
	}
	return d, nil
}

func (s *RetentionStore) write(d retentionDoc) error {
	d.Version = retentionVersion
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("retention: encode: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), retentionFile+".tmp-*")
	if err != nil {
		return fmt.Errorf("retention: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("retention: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("retention: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("retention: close: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("retention: chmod: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		cleanup()
		return fmt.Errorf("retention: rename: %w", err)
	}
	// fsync the directory so the rename itself survives a crash.
	dir, err := os.Open(filepath.Dir(s.path)) // #nosec G304 -- the data dir
	if err != nil {
		return fmt.Errorf("retention: open dir: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("retention: sync dir: %w", err)
	}
	return nil
}

// retainSnapshot is the success-path replacement for an immediate destroy:
// the pre-update snapshot of an applied update is recorded for retention
// instead. It never leaks an unrecorded snapshot: with no store, or when
// recording fails, the snapshot is destroyed now, exactly as before.
func (u *Updater) retainSnapshot(ctx context.Context, res *Result, container, target string, logger *slog.Logger) {
	if u.Snapshots == nil || res.SnapshotID == "" {
		return
	}
	if u.Retention == nil {
		logger.Info("updater: snapshot retention needs a data dir (--data-dir); destroying the snapshot now", "id", res.SnapshotID)
		u.tryDestroySnapshot(ctx, res, logger)
		return
	}
	rec := RetainedSnapshot{
		Container:  container,
		SnapshotID: res.SnapshotID,
		Backend:    u.Snapshots.Name(),
		Target:     target,
		RetainedAt: u.now().UTC(),
	}
	if id, ok := u.Snapshots.(snapshot.Identifier); ok {
		rec.Identity = id.Identity()
	}
	if err := u.Retention.Put(rec); err != nil {
		logger.Warn("updater: could not record the snapshot for retention; destroying it now", "id", res.SnapshotID, "err", err)
		u.tryDestroySnapshot(ctx, res, logger)
		return
	}
	res.SnapshotRetained = true
	logger.Info("updater: pre-update snapshot kept for retention", "id", res.SnapshotID, "container", container, "backend", rec.Backend)
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

// PruneRetainedSnapshots destroys retained snapshots that the policy has
// released: retained before cycleStart (so at least one full successful
// cycle has run since) AND older than SnapshotRetention. A record is removed
// only after Destroy succeeded; any failure keeps it for the next cycle.
// Call it only after a cycle that completed without error.
func (u *Updater) PruneRetainedSnapshots(ctx context.Context, cycleStart time.Time) error {
	return u.PruneRetainedSnapshotsSkipping(ctx, cycleStart, nil)
}

// PruneRetainedSnapshotsSkipping is PruneRetainedSnapshots that also keeps
// the records of the containers in skip (their update this cycle did not
// apply, so an older snapshot may be the last good state).
func (u *Updater) PruneRetainedSnapshotsSkipping(ctx context.Context, cycleStart time.Time, skip map[string]bool) error {
	if u.Retention == nil {
		return nil
	}
	logger := u.Logger
	if logger == nil {
		logger = slog.Default()
	}
	recs, err := u.Retention.List()
	if err != nil {
		return fmt.Errorf("list retained snapshots: %w", err)
	}
	now := u.now()
	var errs []error
	budgetEnd := time.Now().Add(retainedPruneBudget)
	for i, r := range recs {
		if time.Now().After(budgetEnd) {
			logger.Warn("updater: retained-snapshot prune budget used up; the remaining records stay for the next cycle", "budget", retainedPruneBudget.String(), "remaining", len(recs)-i)
			break
		}
		if !r.RetainedAt.Before(cycleStart) || now.Sub(r.RetainedAt) < u.SnapshotRetention {
			continue
		}
		if skip[r.Container] {
			logger.Info("updater: keeping retained snapshot: this cycle's update of the container did not apply", "container", r.Container, "id", r.SnapshotID)
			continue
		}
		if u.Snapshots == nil || u.Snapshots.Name() != r.Backend {
			logger.Warn("updater: cannot destroy retained snapshot: its backend is not configured; keeping the record",
				"container", r.Container, "id", r.SnapshotID, "backend", r.Backend)
			continue
		}
		if id, ok := u.Snapshots.(snapshot.Identifier); ok {
			if cur := id.Identity(); r.Identity != "" && cur != r.Identity {
				logger.Warn("updater: retained snapshot belongs to a different backend target; keeping the record (clean it up by hand)",
					"container", r.Container, "id", r.SnapshotID, "recorded_identity", r.Identity, "configured_identity", cur)
				continue
			}
		}
		dctx, cancel := context.WithTimeout(ctx, retainedDestroyTimeout)
		derr := u.Snapshots.Destroy(dctx, r.SnapshotID)
		cancel()
		if derr != nil && u.snapshotGone(ctx, r) {
			logger.Info("updater: retained snapshot already gone; dropping its record", "container", r.Container, "id", r.SnapshotID)
			derr = nil
		}
		if derr != nil {
			logger.Warn("updater: failed to destroy retained snapshot; will retry next cycle", "container", r.Container, "id", r.SnapshotID, "err", derr)
			errs = append(errs, fmt.Errorf("destroy %s: %w", r.SnapshotID, derr))
			continue
		}
		if rerr := u.Retention.Remove(r.Backend, r.SnapshotID); rerr != nil {
			logger.Warn("updater: destroyed retained snapshot but could not drop its record", "id", r.SnapshotID, "err", rerr)
			errs = append(errs, fmt.Errorf("remove record %s: %w", r.SnapshotID, rerr))
			continue
		}
		logger.Info("updater: destroyed retained snapshot", "container", r.Container, "id", r.SnapshotID)
	}
	return errors.Join(errs...)
}

// snapshotGone reports whether the backend positively no longer lists the
// record's snapshot. Any doubt (no target recorded, List failed, still
// listed) is false: the record stays.
func (u *Updater) snapshotGone(ctx context.Context, r RetainedSnapshot) bool {
	if r.Target == "" {
		return false
	}
	lctx, cancel := context.WithTimeout(ctx, retainedDestroyTimeout)
	defer cancel()
	list, err := u.Snapshots.List(lctx, r.Target)
	if err != nil {
		return false
	}
	for _, s := range list {
		if s.ID == r.SnapshotID {
			return false
		}
	}
	return true
}
