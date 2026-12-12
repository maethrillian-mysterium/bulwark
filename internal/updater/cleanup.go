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
	"strings"
	"syscall"
	"time"

	"github.com/ranklancer/bulwark/internal/docker"
	"github.com/ranklancer/bulwark/internal/snapshot"
)

// imageCleanupFile and imageCleanupLock are the names under the data dir.
const (
	imageCleanupFile = "image-cleanup.json"
	imageCleanupLock = "image-cleanup.lock"
	// imageCleanupVersion is the on-disk schema version.
	// Version 2 added Seq, NextSeq and Pinned; the feature was unreleased
	// when it was bumped, so version 1 files are not migrated.
	imageCleanupVersion = 2
	// maxSupersededPerContainer caps the records kept per container. The
	// oldest beyond it are forgotten WITHOUT removing their images:
	// keeping an image is always safe.
	maxSupersededPerContainer = 20
)

// imageCleanupBudget bounds one whole sweep; records not reached stay for
// the next cycle. A var so tests can shrink it.
var imageCleanupBudget = 5 * time.Minute

// SupersededImage records the image an update replaced. The newest record of
// a container (highest Seq) is its rollback image and is never removed; an
// older one is removed once nothing needs it.
type SupersededImage struct {
	Container string `json:"container"`
	ImageID   string `json:"image_id"`
	// Seq orders a container's records. The store assigns it inside its
	// lock (highest existing + 1); the wall clock is never trusted for
	// order, so a clock that steps back cannot demote the rollback image.
	Seq uint64 `json:"seq"`
	// SupersededAt is for display only.
	SupersededAt time.Time `json:"superseded_at"`
	// Pinned marks an image kept for good: the snapshot of a failed
	// rollback is retained forever, so the image it needs is never
	// removed, never a candidate, never trimmed and never "the newest".
	// Removing a pinned record is a manual edit of the file.
	Pinned bool `json:"pinned,omitempty"`
	// SnapshotID, Backend and Identity name the retained pre-update snapshot
	// of the same update (copied from its retention record), when one was
	// kept. While that retention record exists the image stays: restoring
	// the snapshot may need it.
	SnapshotID string `json:"snapshot_id,omitempty"`
	Backend    string `json:"backend,omitempty"`
	Identity   string `json:"identity,omitempty"`
}

// ImageCleanupStorer persists the superseded-image records.
type ImageCleanupStorer interface {
	Put(SupersededImage) error
	List() ([]SupersededImage, error)
	// RemoveImages drops every record whose ImageID is in ids.
	RemoveImages(ids []string) error
	// Drop forgets exactly the given records (the image is not touched).
	Drop(recs []SupersededImage) error
}

// ImageCleanupStore is the file-backed ImageCleanupStorer, written
// atomically and read-modify-written under an exclusive flock on a sibling
// lock file, like RetentionStore. A corrupt file is an error, never a silent
// reset.
type ImageCleanupStore struct {
	path string
	lock string
}

// NewImageCleanupStore returns the store rooted at dataDir. It does not
// touch the disk until first use.
func NewImageCleanupStore(dataDir string) *ImageCleanupStore {
	return &ImageCleanupStore{
		path: filepath.Join(dataDir, imageCleanupFile),
		lock: filepath.Join(dataDir, imageCleanupLock),
	}
}

type imageCleanupDoc struct {
	Version int `json:"version"`
	// NextSeq is the next Seq to hand out; it never goes down even when the
	// newest records are removed.
	NextSeq uint64            `json:"next_seq"`
	Images  []SupersededImage `json:"images"`
}

// normImageID lowercases an image ID and adds the sha256: prefix to a bare
// 64-character hex digest, so IDs from different Docker endpoints compare
// equal. Anything else is returned lowercased as is.
func normImageID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) == 64 {
		hexOnly := true
		for _, c := range id {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				hexOnly = false
				break
			}
		}
		if hexOnly {
			return "sha256:" + id
		}
	}
	return id
}

// Put appends a record, assigning its Seq and normalising its image ID.
func (s *ImageCleanupStore) Put(r SupersededImage) error {
	if r.Container == "" || r.ImageID == "" {
		return errors.New("image cleanup: record needs a container and an image id")
	}
	r.ImageID = normImageID(r.ImageID)
	return s.update(func(d *imageCleanupDoc) {
		seq := d.NextSeq
		for _, e := range d.Images {
			if e.Seq >= seq {
				seq = e.Seq + 1
			}
		}
		if seq == 0 {
			seq = 1
		}
		r.Seq = seq
		d.NextSeq = seq + 1
		d.Images = append(d.Images, r)
	})
}

// List returns every record, oldest (lowest Seq) first.
func (s *ImageCleanupStore) List() ([]SupersededImage, error) {
	var out []SupersededImage
	err := s.locked(func() error {
		d, err := s.read()
		if err != nil {
			return err
		}
		out = d.Images
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

// RemoveImages drops every record whose ImageID is in ids.
func (s *ImageCleanupStore) RemoveImages(ids []string) error {
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		drop[normImageID(id)] = true
	}
	return s.update(func(d *imageCleanupDoc) {
		kept := d.Images[:0:0]
		for _, r := range d.Images {
			if r.Pinned || !drop[normImageID(r.ImageID)] {
				kept = append(kept, r)
			}
		}
		d.Images = kept
	})
}

// Drop forgets exactly the given records (matched on every field).
func (s *ImageCleanupStore) Drop(recs []SupersededImage) error {
	return s.update(func(d *imageCleanupDoc) {
		kept := d.Images[:0:0]
		for _, r := range d.Images {
			gone := false
			for _, x := range recs {
				if sameSuperseded(r, x) {
					gone = true
					break
				}
			}
			if !gone {
				kept = append(kept, r)
			}
		}
		d.Images = kept
	})
}

func sameSuperseded(a, b SupersededImage) bool {
	return a.Seq == b.Seq && a.Container == b.Container && a.ImageID == b.ImageID && a.Pinned == b.Pinned
}

func (s *ImageCleanupStore) update(mut func(*imageCleanupDoc)) error {
	return s.locked(func() error {
		d, err := s.read()
		if err != nil {
			return err
		}
		mut(&d)
		return s.write(d)
	})
}

func (s *ImageCleanupStore) locked(fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(s.lock), 0o750); err != nil {
		return fmt.Errorf("image cleanup: create data dir: %w", err)
	}
	f, err := os.OpenFile(s.lock, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- <dataDir>/image-cleanup.lock, built by NewImageCleanupStore
	if err != nil {
		return fmt.Errorf("image cleanup: open lock: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits in int
		return fmt.Errorf("image cleanup: lock: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }() // #nosec G115 -- a file descriptor fits in int
	return fn()
}

func (s *ImageCleanupStore) read() (imageCleanupDoc, error) {
	b, err := os.ReadFile(s.path) // #nosec G304 -- <dataDir>/image-cleanup.json
	if errors.Is(err, fs.ErrNotExist) {
		return imageCleanupDoc{Version: imageCleanupVersion}, nil
	}
	if err != nil {
		return imageCleanupDoc{}, fmt.Errorf("image cleanup: read %s: %w", s.path, err)
	}
	var d imageCleanupDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return imageCleanupDoc{}, fmt.Errorf("image cleanup: %s is corrupt (fix or remove it; superseded images are listed in it): %w", s.path, err)
	}
	if d.Version != imageCleanupVersion {
		return imageCleanupDoc{}, fmt.Errorf("image cleanup: %s has unsupported version %d", s.path, d.Version)
	}
	return d, nil
}

func (s *ImageCleanupStore) write(d imageCleanupDoc) error {
	d.Version = imageCleanupVersion
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("image cleanup: encode: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), imageCleanupFile+".tmp-*")
	if err != nil {
		return fmt.Errorf("image cleanup: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("image cleanup: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("image cleanup: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("image cleanup: close: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("image cleanup: chmod: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		cleanup()
		return fmt.Errorf("image cleanup: rename: %w", err)
	}
	// fsync the directory so the rename itself survives a crash.
	dir, err := os.Open(filepath.Dir(s.path)) // #nosec G304 -- the data dir
	if err != nil {
		return fmt.Errorf("image cleanup: open dir: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("image cleanup: sync dir: %w", err)
	}
	return nil
}

// recordSupersededImage is called once the update is decided (the new
// container is healthy and its dependents are re-pointed) and BEFORE the old
// container is removed: once the old container is gone its image can look
// unused to a sweep in another process (`run` and `scan --apply` can share a
// data dir), so the record must already be there. Not recording is the safe
// direction (the image is simply never cleaned), so every doubt skips it: no
// store, no old image ID, an unreadable new container, or a new container
// that did not actually move off the old image. A store error is a warning
// and never changes the outcome.
func (u *Updater) recordSupersededImage(ctx context.Context, res *Result, container string, insp *docker.ContainerInspect, newID string, logger *slog.Logger) {
	if u.ImageCleanup == nil || insp == nil || insp.Image == "" {
		return
	}
	cur, err := u.Docker.InspectContainer(ctx, newID)
	if err != nil || cur == nil || cur.Image == "" || normImageID(cur.Image) == normImageID(insp.Image) {
		logger.Info("updater: not recording the superseded image for cleanup: the new container's image could not be confirmed as different", "container", container, "err", err)
		return
	}
	rec := SupersededImage{Container: container, ImageID: insp.Image, SupersededAt: u.now().UTC()}
	// The snapshot is retained right after this call; when that fails the
	// stale reference only keeps the image longer (no matching retention
	// record), which is the safe direction.
	if u.Snapshots != nil && u.Retention != nil && res.SnapshotID != "" {
		rec.SnapshotID = res.SnapshotID
		rec.Backend = u.Snapshots.Name()
		if id, ok := u.Snapshots.(snapshot.Identifier); ok {
			rec.Identity = id.Identity()
		}
	}
	if err := u.ImageCleanup.Put(rec); err != nil {
		logger.Warn("updater: could not record the superseded image for cleanup; the image stays", "container", container, "image", insp.Image, "err", err)
		res.Warnings = append(res.Warnings, fmt.Sprintf("image cleanup: could not record the superseded image %s: %v", insp.Image, err))
		return
	}
	logger.Info("updater: superseded image recorded for cleanup", "container", container, "image", insp.Image)
}

// pinFailedRollbackImage runs when ApplyWithOptions returns. A failed
// rollback keeps its pre-update snapshot forever (it may be the only good
// copy of the data), and restoring it needs the image the container ran, so
// that image is recorded as pinned: never removed. Removing the record is a
// manual edit of image-cleanup.json.
func (u *Updater) pinFailedRollbackImage(res *Result, container string, insp *docker.ContainerInspect, logger *slog.Logger) {
	if u.ImageCleanup == nil || insp == nil || insp.Image == "" || res.Outcome != OutcomeRollbackFailed || res.SnapshotID == "" || u.Snapshots == nil {
		return
	}
	rec := SupersededImage{Container: container, ImageID: insp.Image, SupersededAt: u.now().UTC(), Pinned: true, SnapshotID: res.SnapshotID, Backend: u.Snapshots.Name()}
	if id, ok := u.Snapshots.(snapshot.Identifier); ok {
		rec.Identity = id.Identity()
	}
	if err := u.ImageCleanup.Put(rec); err != nil {
		logger.Warn("updater: could not pin the image behind a failed-rollback snapshot", "container", container, "image", insp.Image, "err", err)
		res.Warnings = append(res.Warnings, fmt.Sprintf("image cleanup: could not pin image %s of the failed-rollback snapshot %s: %v", insp.Image, res.SnapshotID, err))
		return
	}
	logger.Info("updater: image behind the failed-rollback snapshot pinned (never cleaned up)", "container", container, "image", insp.Image, "snapshot", res.SnapshotID)
}

// CleanupSupersededImages removes the images that updates superseded and
// that nothing needs any more. It is fail-closed: any doubt keeps an image.
// An image is never removed while it is
//   - used by any container (running, stopped, held, *-bulwark-old),
//   - the newest (highest Seq) superseded image of any container (its
//     rollback image),
//   - pinned (the snapshot of a failed rollback needs it),
//   - tied to a retained snapshot that still exists, or named by any
//     retention record, or
//   - recorded for a container in skip (its update did not apply this cycle).
//
// Nothing is removed in a pass where a container reports no image ID or a
// retention record predates the Image field. Removal never forces; the
// daemon refuses an image still in use. An error reading the containers,
// the records or the retention records removes nothing. It returns the IDs
// it removed.
func (u *Updater) CleanupSupersededImages(ctx context.Context, skip map[string]bool) ([]string, error) {
	if u.ImageCleanup == nil {
		return nil, nil
	}
	logger := u.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// Containers FIRST, records second: an update records the superseded
	// image before it removes the old container, so any image that is
	// unused at list time is already recorded when the records are read.
	conts, err := u.Docker.ListContainers(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	recs, err := u.ImageCleanup.List()
	if err != nil {
		return nil, fmt.Errorf("list superseded images: %w", err)
	}
	if len(recs) == 0 {
		return nil, nil
	}
	protected := make(map[string]bool, len(conts))
	for _, c := range conts {
		if c.ImageID == "" {
			logger.Info("updater: a container reports no image ID; image cleanup removes nothing this pass", "container", c.Name)
			return nil, nil
		}
		protected[normImageID(c.ImageID)] = true
	}
	var retained []RetainedSnapshot
	if u.Retention != nil {
		if retained, err = u.Retention.List(); err != nil {
			return nil, fmt.Errorf("list retained snapshots: %w", err)
		}
	}
	retImages := map[string]bool{}
	legacy := 0
	for _, s := range retained {
		if s.Image == "" {
			legacy++
			continue
		}
		retImages[normImageID(s.Image)] = true
		protected[normImageID(s.Image)] = true
	}
	if legacy > 0 {
		logger.Info("updater: retained snapshots from before image tracking exist; image cleanup removes nothing until they expire", "records", legacy)
		return nil, nil
	}
	snapshotHeld := func(r SupersededImage) bool {
		if r.SnapshotID == "" {
			return false
		}
		if u.Retention == nil {
			return true // the snapshot may still exist and need this image
		}
		for _, s := range retained {
			if s.Backend == r.Backend && s.Identity == r.Identity && s.SnapshotID == r.SnapshotID {
				return true
			}
		}
		return false
	}
	retentionProtected := func(r SupersededImage) bool { return snapshotHeld(r) || retImages[normImageID(r.ImageID)] }

	// Per container, oldest (lowest Seq) first; the newest is the rollback
	// image. Pinned records only protect their image.
	byContainer := map[string][]SupersededImage{}
	for _, r := range recs {
		if r.Pinned {
			protected[normImageID(r.ImageID)] = true
			continue
		}
		byContainer[r.Container] = append(byContainer[r.Container], r)
	}
	for _, r := range recs {
		if !r.Pinned && (snapshotHeld(r) || skip[r.Container]) {
			protected[normImageID(r.ImageID)] = true
		}
	}
	var candidates []string
	seen := map[string]bool{}
	names := make([]string, 0, len(byContainer))
	for n := range byContainer {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		list := byContainer[n]
		sort.SliceStable(list, func(i, j int) bool { return list[i].Seq < list[j].Seq })
		byContainer[n] = list
		protected[normImageID(list[len(list)-1].ImageID)] = true
	}
	for _, n := range names {
		list := byContainer[n]
		for _, r := range list[:len(list)-1] {
			id := normImageID(r.ImageID)
			if !seen[id] {
				seen[id] = true
				candidates = append(candidates, id)
			}
		}
	}

	var removed []string
	budgetEnd := time.Now().Add(imageCleanupBudget)
	bctx, bcancel := context.WithDeadline(ctx, budgetEnd)
	defer bcancel()
	for i, id := range candidates {
		if ctx.Err() != nil {
			break // shutting down: the rest stays for the next run
		}
		if time.Now().After(budgetEnd) {
			logger.Warn("updater: image cleanup budget used up; the remaining images stay for the next cycle", "budget", imageCleanupBudget.String(), "remaining", len(candidates)-i)
			break
		}
		if protected[id] {
			continue
		}
		rerr := u.Docker.RemoveImage(bctx, id)
		switch {
		case rerr == nil || errors.Is(rerr, docker.ErrImageNotFound):
		case errors.Is(rerr, docker.ErrImageConflict):
			logger.Info("updater: Docker refused to remove a superseded image (in use or tagged elsewhere); keeping it", "image", id, "err", rerr)
			continue
		case errors.Is(rerr, docker.ErrImageNotDeleted):
			logger.Info("updater: Docker only untagged a superseded image (it is still there); keeping its records", "image", id, "err", rerr)
			continue
		default:
			logger.Warn("updater: could not remove a superseded image; will retry next cycle", "image", id, "err", rerr)
			continue
		}
		if rerr == nil {
			logger.Info("updater: removed superseded image", "container", containersOf(recs, id), "image", id)
			removed = append(removed, id)
		}
		if err := u.ImageCleanup.RemoveImages([]string{id}); err != nil {
			return removed, fmt.Errorf("drop records for image %s: %w", id, err)
		}
	}

	// Cap growth: forget (do not remove) the oldest records beyond the cap,
	// never one a retained snapshot still protects.
	var excess []SupersededImage
	for _, n := range names {
		list := byContainer[n]
		if len(list) <= maxSupersededPerContainer {
			continue
		}
		for _, r := range list[:len(list)-maxSupersededPerContainer] {
			if !retentionProtected(r) {
				excess = append(excess, r)
			}
		}
	}
	if len(excess) > 0 {
		if err := u.ImageCleanup.Drop(excess); err != nil {
			return removed, fmt.Errorf("trim superseded-image records: %w", err)
		}
	}
	return removed, nil
}

// containersOf names the containers that superseded the image, for logs.
func containersOf(recs []SupersededImage, id string) []string {
	var out []string
	for _, r := range recs {
		if normImageID(r.ImageID) == id {
			out = append(out, r.Container)
		}
	}
	return out
}
