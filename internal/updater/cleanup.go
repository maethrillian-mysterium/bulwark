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

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot"
)

// imageCleanupFile and imageCleanupLock are the names under the data dir.
const (
	imageCleanupFile = "image-cleanup.json"
	imageCleanupLock = "image-cleanup.lock"
	// imageCleanupBlocked is a marker file: while it exists the sweep
	// removes nothing. It is written when bulwark could not record a pin or
	// a lease (it cannot tell what is safe to remove), and cleared only by
	// the operator, after checking.
	imageCleanupBlocked = "image-cleanup.blocked"
	// leaseMaxAge is how long an apply lease blocks the sweep. A lease older
	// than this belongs to a crashed process: it is converted into a pin of
	// its image (see convertStaleLeases), never silently dropped.
	leaseMaxAge = 24 * time.Hour
	// leaseFutureSlack is how far into the future a lease may be dated
	// before it counts as stale (a clock that stepped back).
	leaseFutureSlack = 5 * time.Minute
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
	// Lease marks an in-flight update (written before the pull, dropped when
	// the update returns). The sweep removes nothing while a fresh lease
	// exists. A lease carries the image the container runs (and, once taken,
	// its snapshot fields), is never a candidate, never "the newest" and is
	// never trimmed by the cap. A stale lease (older than leaseMaxAge,
	// undated, or dated in the future) is converted into a Pinned record of
	// that image: a crashed update may have left a snapshot that needs it.
	Lease    bool      `json:"lease,omitempty"`
	LeasedAt time.Time `json:"leased_at,omitzero"`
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
	// Lease records an in-flight update of container, which runs image, and
	// returns the record (for Drop and AttachSnapshot).
	Lease(container, image string, at time.Time) (SupersededImage, error)
	// AttachSnapshot sets the snapshot fields of lease in place. It does
	// nothing when the lease is gone or was converted to a pin meanwhile.
	AttachSnapshot(lease SupersededImage, snapshotID, backend, identity string) error
	// ConvertStaleLeases turns every stale lease with an image into a pinned
	// record and removes every stale lease without one (returned in dropped:
	// the caller must block the sweep for them).
	ConvertStaleLeases(now time.Time, all bool) (pinned, dropped []SupersededImage, err error)
	// MarkBlocked appends a line to the marker that stops the sweep; Blocked
	// reports whether it exists (an error to find out counts as blocked).
	MarkBlocked(reason string) error
	Blocked() (bool, string)
}

// ImageCleanupStore is the file-backed ImageCleanupStorer, written
// atomically and read-modify-written under an exclusive flock on a sibling
// lock file, like RetentionStore. A corrupt file is an error, never a silent
// reset.
type ImageCleanupStore struct {
	path string
	lock string
	// Now is the store's clock for stale-lease conversion and marker lines;
	// time.Now when nil.
	Now func() time.Time
}

func (s *ImageCleanupStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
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

// Put appends a record, assigning its Seq and normalising its image ID. Under
// the same lock it converts stale leases (see convertStaleLeases), drops an
// exact duplicate pin, and trims a container's oldest records beyond the cap
// when they name no snapshot (Put cannot see retention, so a record with a
// SnapshotID is only ever trimmed by the sweep).
func (s *ImageCleanupStore) Put(r SupersededImage) error {
	if r.Container == "" || r.ImageID == "" || r.Lease {
		return errors.New("image cleanup: record needs a container and an image id (leases use Lease)")
	}
	r.ImageID = normImageID(r.ImageID)
	var pinned, dropped []SupersededImage
	err := s.update(func(d *imageCleanupDoc) {
		pinned, dropped = convertStaleLeases(d, s.now(), false)
		if !(r.Pinned && hasPin(d, r)) {
			appendRecord(d, &r)
		}
		trimUnreferenced(d, r.Container)
	})
	if err != nil {
		return err
	}
	return s.afterConvert(pinned, dropped)
}

// appendRecord assigns the next Seq and appends the record.
func appendRecord(d *imageCleanupDoc, r *SupersededImage) {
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
	d.Images = append(d.Images, *r)
}

// leaseStale reports whether a lease no longer proves an update in flight:
// older than leaseMaxAge, undated, or dated more than leaseFutureSlack ahead.
func leaseStale(r SupersededImage, now time.Time) bool {
	at := r.LeasedAt
	if at.IsZero() {
		at = r.SupersededAt
	}
	return at.IsZero() || now.Sub(at) >= leaseMaxAge || at.After(now.Add(leaseFutureSlack))
}

// pinKey identifies a pin for deduplication.
func pinKey(r SupersededImage) string {
	return normImageID(r.ImageID) + "\x00" + r.Backend + "\x00" + r.Identity + "\x00" + r.SnapshotID
}

func hasPin(d *imageCleanupDoc, r SupersededImage) bool {
	for _, e := range d.Images {
		if e.Pinned && pinKey(e) == pinKey(r) {
			return true
		}
	}
	return false
}

// convertStaleLeases turns each stale lease that names an image into a Pinned
// record of that image (snapshot fields kept), so a crash never makes the
// image removable. A stale lease without an image cannot be turned into a
// pin: it is removed and returned in dropped, for the caller to block the
// sweep. Duplicate pins collapse.
//
// With all set, every lease counts as stale: the caller holds the apply lock,
// so no update is in flight and any lease seen belongs to a crashed one.
func convertStaleLeases(d *imageCleanupDoc, now time.Time, all bool) (pinned, dropped []SupersededImage) {
	kept := d.Images[:0:0]
	seenPin := map[string]bool{}
	for _, r := range d.Images {
		if r.Lease && (all || leaseStale(r, now)) {
			if r.ImageID == "" {
				dropped = append(dropped, r)
				continue
			}
			r.Lease, r.Pinned = false, true
			r.ImageID = normImageID(r.ImageID)
			if r.SupersededAt.IsZero() {
				r.SupersededAt = now.UTC()
			}
			r.LeasedAt = time.Time{}
			pinned = append(pinned, r)
		}
		if r.Pinned {
			if seenPin[pinKey(r)] {
				continue
			}
			seenPin[pinKey(r)] = true
		}
		kept = append(kept, r)
	}
	d.Images = kept
	return pinned, dropped
}

// trimUnreferenced forgets (never removes the image of) the oldest unpinned,
// non-lease records of container beyond the cap that name no snapshot. The
// newest record is never among them.
func trimUnreferenced(d *imageCleanupDoc, container string) {
	var idx []int
	for i, r := range d.Images {
		if r.Container == container && !r.Pinned && !r.Lease {
			idx = append(idx, i)
		}
	}
	if len(idx) <= maxSupersededPerContainer {
		return
	}
	sort.SliceStable(idx, func(a, b int) bool { return d.Images[idx[a]].Seq < d.Images[idx[b]].Seq })
	drop := map[int]bool{}
	for _, i := range idx[:len(idx)-maxSupersededPerContainer] {
		if d.Images[i].SnapshotID == "" {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return
	}
	kept := d.Images[:0:0]
	for i, r := range d.Images {
		if !drop[i] {
			kept = append(kept, r)
		}
	}
	d.Images = kept
}

// afterConvert reports conversions made inside Put/Lease: each pin is logged
// at Warn, and a stale lease without an image writes the blocked marker.
func (s *ImageCleanupStore) afterConvert(pinned, dropped []SupersededImage) error {
	for _, r := range pinned {
		slog.Warn("updater: a stale image-cleanup lease was converted into a pin of its image (a crashed update may have left a snapshot that needs it)", "container", r.Container, "image", r.ImageID)
	}
	var errs []error
	for _, r := range dropped {
		reason := fmt.Sprintf("a stale lease of %s named no image, so no pin could be written", r.Container)
		slog.Warn("updater: "+reason+"; image cleanup is blocked until the marker file is removed", "container", r.Container)
		if err := s.MarkBlocked(reason); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ConvertStaleLeases converts the stale leases under the lock (see
// convertStaleLeases; all converts every lease) and returns what it did. The caller logs and blocks.
func (s *ImageCleanupStore) ConvertStaleLeases(now time.Time, all bool) (pinned, dropped []SupersededImage, err error) {
	err = s.update(func(d *imageCleanupDoc) { pinned, dropped = convertStaleLeases(d, now, all) })
	return pinned, dropped, err
}

// Lease appends a lease record for an in-flight update of container, which
// runs image. Stale leases are converted first, under the same lock.
func (s *ImageCleanupStore) Lease(container, image string, at time.Time) (SupersededImage, error) {
	if container == "" {
		return SupersededImage{}, errors.New("image cleanup: a lease needs a container")
	}
	r := SupersededImage{Container: container, ImageID: normImageID(image), Lease: true, LeasedAt: at, SupersededAt: at}
	var pinned, dropped []SupersededImage
	err := s.update(func(d *imageCleanupDoc) {
		pinned, dropped = convertStaleLeases(d, s.now(), false)
		appendRecord(d, &r)
	})
	if err != nil {
		return r, err
	}
	return r, s.afterConvert(pinned, dropped)
}

// AttachSnapshot sets the snapshot fields of the lease record in place.
func (s *ImageCleanupStore) AttachSnapshot(lease SupersededImage, snapshotID, backend, identity string) error {
	return s.update(func(d *imageCleanupDoc) {
		for i, r := range d.Images {
			if sameSuperseded(r, lease) {
				d.Images[i].SnapshotID, d.Images[i].Backend, d.Images[i].Identity = snapshotID, backend, identity
			}
		}
	})
}

// MarkBlocked appends one line (UTC time and reason) to the blocked marker,
// then fsyncs the file and its directory, so the marker survives a crash.
func (s *ImageCleanupStore) MarkBlocked(reason string) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	p := filepath.Join(dir, imageCleanupBlocked)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- marker in the data dir
	if err != nil {
		return err
	}
	reason = strings.NewReplacer("\n", " ", "\r", " ").Replace(reason)
	if _, err := fmt.Fprintf(f, "%s %s\n", s.now().UTC().Format(time.RFC3339), reason); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- the data dir
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// Blocked reports whether the marker exists. Any error other than "does not
// exist" counts as blocked: keeping images is the safe direction.
func (s *ImageCleanupStore) Blocked() (bool, string) {
	p := filepath.Join(filepath.Dir(s.path), imageCleanupBlocked)
	if _, err := os.Stat(p); err == nil {
		return true, p
	} else if errors.Is(err, fs.ErrNotExist) {
		return false, p
	}
	return true, p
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
			if r.Pinned || r.Lease || !drop[normImageID(r.ImageID)] {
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
	return a.Seq == b.Seq && a.Container == b.Container && a.ImageID == b.ImageID && a.Pinned == b.Pinned && a.Lease == b.Lease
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
// unused to a sweep, so the record must already be there. The apply lock
// now keeps a sweep in another process (`run` and `scan --apply` can share a
// data dir) out; the ordering stays as defence in depth. Not recording is the safe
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

// holdImageCleanupLease records, before the update pulls anything, that an
// update of container (which runs image) is in flight. It returns the func
// that drops the lease (deferred by the caller so it runs on every return
// path) and the func that stores the snapshot taken for this update in the
// lease. The apply lock excludes a sweep in another process while the update
// runs; the lease is kept as defence in depth (a sweep that did see it
// would otherwise see this update's old image unused and unrecorded). A
// lease left behind by a crash is settled by startup recovery, or becomes a
// pin of its image in the next sweep. A
// store failure aborts nothing but blocks the sweep via the marker file.
func (u *Updater) holdImageCleanupLease(res *Result, container, image string, logger *slog.Logger) (drop func(), noteSnapshot func(snapshotID string)) {
	if u.ImageCleanup == nil {
		return func() {}, func(string) {}
	}
	rec, err := u.ImageCleanup.Lease(container, image, u.now().UTC())
	if err != nil {
		logger.Error("updater: could not record the image-cleanup lease; image cleanup is blocked until the marker file is removed", "container", container, "err", err)
		res.Warnings = append(res.Warnings, fmt.Sprintf("image cleanup: could not record the apply lease of %s: %v; image cleanup is blocked", container, err))
		u.blockImageCleanup(fmt.Sprintf("could not record the apply lease of %s: %v", container, err), logger)
		return func() {}, func(string) {}
	}
	drop = func() {
		if err := u.ImageCleanup.Drop([]SupersededImage{rec}); err != nil {
			logger.Warn("updater: could not drop the image-cleanup lease; the next sweep turns it into a pin", "container", container, "err", err)
		}
	}
	noteSnapshot = func(snapshotID string) {
		if u.Snapshots == nil || snapshotID == "" {
			return
		}
		identity := ""
		if id, ok := u.Snapshots.(snapshot.Identifier); ok {
			identity = id.Identity()
		}
		if err := u.ImageCleanup.AttachSnapshot(rec, snapshotID, u.Snapshots.Name(), identity); err != nil {
			logger.Warn("updater: could not store the snapshot in the image-cleanup lease (the lease still protects the image)", "container", container, "snapshot", snapshotID, "err", err)
		}
	}
	return drop, noteSnapshot
}

// blockImageCleanup writes the marker that stops the sweep (best effort: a
// failure is logged; the caller has already logged the cause).
func (u *Updater) blockImageCleanup(reason string, logger *slog.Logger) {
	if err := u.ImageCleanup.MarkBlocked(reason); err != nil {
		logger.Error("updater: could not write the image-cleanup blocked marker", "err", err)
	}
}

// pinKeptSnapshotImage runs when ApplyWithOptions returns. Whatever the
// outcome, a snapshot that was neither destroyed nor recorded for retention
// is kept and untracked: after a failed rollback it is kept for good (it may
// be the only good copy of the data), after a clean one the restored
// snapshot is never destroyed or retained either, and a failed destroy
// leaves it behind. Restoring it needs the image the container ran, so that
// image is recorded as pinned: never removed. A pin
// that cannot be recorded blocks the sweep (marker file), because the image
// would otherwise look removable. Removing a pin is a manual edit of
// image-cleanup.json.
func (u *Updater) pinKeptSnapshotImage(res *Result, container string, insp *docker.ContainerInspect, logger *slog.Logger) {
	if u.ImageCleanup == nil || insp == nil || insp.Image == "" || res.SnapshotID == "" || res.SnapshotDestroyed || res.SnapshotRetained || u.Snapshots == nil {
		return
	}
	if !u.pinSnapshotImage(container, insp.Image, res.SnapshotID, "", logger) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("image cleanup: could not pin image %s of the kept snapshot %s; image cleanup is blocked", insp.Image, res.SnapshotID))
	}
}

// pinSnapshotImage records imageID as pinned for a snapshot left on disk,
// and blocks the sweep (marker) when it cannot: an empty imageID or a failed
// write. It reports whether the pin is in place. reason names the caller's
// situation for the marker.
func (u *Updater) pinSnapshotImage(container, imageID, snapshotID, reason string, logger *slog.Logger) bool {
	if u.ImageCleanup == nil {
		return true
	}
	if imageID == "" {
		logger.Error("updater: no image ID for a kept snapshot; image cleanup is blocked until the marker file is removed", "container", container, "snapshot", snapshotID)
		u.blockImageCleanup(withReason(reason, fmt.Sprintf("the old image of %s is unknown, so the image behind kept snapshot %s could not be pinned", container, snapshotID)), logger)
		return false
	}
	rec := SupersededImage{Container: container, ImageID: imageID, SupersededAt: u.now().UTC(), Pinned: true, SnapshotID: snapshotID}
	if u.Snapshots != nil {
		rec.Backend = u.Snapshots.Name()
		if id, ok := u.Snapshots.(snapshot.Identifier); ok {
			rec.Identity = id.Identity()
		}
	}
	if err := u.ImageCleanup.Put(rec); err != nil {
		logger.Error("updater: could not pin the image behind a kept snapshot; image cleanup is blocked until the marker file is removed", "container", container, "image", imageID, "snapshot", snapshotID, "err", err)
		u.blockImageCleanup(withReason(reason, fmt.Sprintf("could not pin image %s of kept snapshot %s for %s: %v", imageID, snapshotID, container, err)), logger)
		return false
	}
	logger.Info("updater: image behind the kept snapshot pinned (never cleaned up)", "container", container, "image", imageID, "snapshot", snapshotID)
	return true
}

func withReason(reason, msg string) string {
	if reason == "" {
		return msg
	}
	return reason + ": " + msg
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
	// A caller that has already given up gets no sweep. Checked first: when
	// the lock is free, lockApply's select would otherwise pick at random.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	logger := u.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// The sweep holds the apply lock (U10i), in-process and across processes
	// sharing the data dir, so no update runs while it decides and removes.
	// The leases and rechecks below stay as a second layer.
	unlock, err := u.lockApply(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Every store writer runs under the apply lock, so a lease seen here
	// belongs to a crashed update (recovery settles the ones it knows). It
	// becomes a pin of its image at once, never vanishes; one without an
	// image blocks the sweep through the marker.
	pinnedNow, droppedNow, err := u.ImageCleanup.ConvertStaleLeases(u.now(), true)
	if err != nil {
		return nil, fmt.Errorf("convert stale leases: %w", err)
	}
	for _, r := range pinnedNow {
		logger.Warn("updater: an orphaned image-cleanup lease (a crashed update) was converted into a pin of its image (it may have left a snapshot that needs it)", "container", r.Container, "image", r.ImageID)
	}
	for _, r := range droppedNow {
		reason := fmt.Sprintf("an orphaned lease of %s named no image, so no pin could be written", r.Container)
		logger.Warn("updater: "+reason+"; image cleanup is blocked until the marker file is removed", "container", r.Container)
		u.blockImageCleanup(reason, logger)
	}
	if blocked, marker := u.ImageCleanup.Blocked(); blocked {
		logger.Warn("updater: image cleanup is blocked (a pin or lease could not be recorded, or the marker cannot be read); removing nothing. After checking image-cleanup.json and the container list, delete the marker to resume", "marker", marker)
		return nil, nil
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
	fresh := 0
	kept := recs[:0:0]
	for _, r := range recs {
		if r.Lease {
			fresh++ // all were converted above; one here appeared since
			continue
		}
		kept = append(kept, r)
	}
	if fresh > 0 {
		logger.Warn("updater: an image-cleanup lease appeared during the sweep; image cleanup removes nothing this pass", "leases", fresh)
		return nil, nil
	}
	recs = kept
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
	var legacy []string
	for _, s := range retained {
		if s.Image == "" {
			legacy = append(legacy, s.Container+"/"+s.SnapshotID)
			continue
		}
		retImages[normImageID(s.Image)] = true
		protected[normImageID(s.Image)] = true
	}
	if len(legacy) > 0 {
		logger.Warn("updater: retained snapshots from before image tracking exist; image cleanup removes nothing until they are pruned (or you add their image, see docs/DEPLOY.md)", "records", strings.Join(legacy, ", "))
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
		if why, err := u.recheckBeforeRemove(id); err != nil {
			return removed, err
		} else if why != "" {
			logger.Warn("updater: the image records changed during the pass; stopping, nothing more is removed", "image", id, "why", why)
			return removed, nil
		}
		rerr := u.Docker.RemoveImage(bctx, id)
		switch {
		case rerr == nil || errors.Is(rerr, docker.ErrImageNotFound):
		case errors.Is(rerr, docker.ErrImageConflict):
			logger.Info("updater: Docker refused to remove a superseded image (in use, or referenced by several repositories); keeping it", "image", id, "err", rerr)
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

// recheckBeforeRemove re-reads the store (under its lock) right before a
// RemoveImage: another process may have started an update, made the candidate
// a container's newest record, or pinned it since the pass began. A non-empty
// reason, or an error, stops the pass (fail closed).
func (u *Updater) recheckBeforeRemove(id string) (string, error) {
	if blocked, _ := u.ImageCleanup.Blocked(); blocked {
		return "the blocked marker appeared", nil
	}
	recs, err := u.ImageCleanup.List()
	if err != nil {
		return "", fmt.Errorf("re-read superseded images: %w", err)
	}
	newest := map[string]SupersededImage{}
	for _, r := range recs {
		switch {
		case r.Lease:
			return "an update is in flight (lease)", nil
		case r.Pinned:
			if normImageID(r.ImageID) == id {
				return "the image is pinned", nil
			}
		default:
			if n, ok := newest[r.Container]; !ok || r.Seq > n.Seq {
				newest[r.Container] = r
			}
		}
	}
	for _, r := range newest {
		if normImageID(r.ImageID) == id {
			return "the image is now the rollback image of " + r.Container, nil
		}
	}
	return "", nil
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
