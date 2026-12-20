package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
)

func imgID(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// imgDocker gives each created container a fresh ID and an image ID taken
// from newImages, so a chain of updates can be driven through the real
// ApplyWithOptions flow.
type imgDocker struct {
	*fakeDocker
	mu        sync.Mutex
	n         int
	newImages []string
}

func (d *imgDocker) CreateContainer(ctx context.Context, name string, cfg docker.CreateContainerConfig) (string, error) {
	id, err := d.fakeDocker.CreateContainer(ctx, name, cfg)
	if err != nil {
		return id, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.n++
	nid := fmt.Sprintf("c%d", d.n)
	c := d.containers[id]
	delete(d.containers, id)
	c.ID = nid
	if len(d.newImages) > 0 {
		c.Image, d.newImages = d.newImages[0], d.newImages[1:]
	}
	d.containers[nid] = c
	return nid, nil
}

// RemoveContainer also forgets the container, like the engine: a chain of
// updates must not trip over the previous update's preserved container
// (the U10i preserved-name check).
func (d *imgDocker) RemoveContainer(ctx context.Context, id string, force bool) error {
	if err := d.fakeDocker.RemoveContainer(ctx, id, force); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.containers, id)
	return nil
}

type cleanupFixture struct {
	t     *testing.T
	fd    *imgDocker
	store *ImageCleanupStore
	u     *Updater
}

func newCleanupFixture(t *testing.T, startImage string, newImages ...string) *cleanupFixture {
	t.Helper()
	insp := sampleInspect("old-id", "sonarr", "example.com/sonarr:1.0")
	insp.Image = startImage
	fd := &imgDocker{
		fakeDocker: &fakeDocker{containers: map[string]*docker.ContainerInspect{"old-id": insp}},
		newImages:  newImages,
	}
	store := NewImageCleanupStore(t.TempDir())
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	base := time.Now() // the health wait polls Now, so it must advance
	u := &Updater{
		Docker: fd, ImageCleanup: store,
		StartupGrace: time.Millisecond, StabilityWindow: time.Millisecond,
		HealthInterval: time.Millisecond, HealthTimeout: 100 * time.Millisecond,
		Now: func() time.Time { return t0.Add(time.Since(base)) },
	}
	store.Now = u.Now // leases are dated by u.Now: the store must judge them by the same clock
	return &cleanupFixture{t: t, fd: fd, store: store, u: u}
}

func (f *cleanupFixture) update(id string) Result {
	f.t.Helper()
	return f.u.ApplyWithOptions(context.Background(), id, "example.com/sonarr:next", ApplyOptions{})
}

func (f *cleanupFixture) records() []SupersededImage {
	f.t.Helper()
	recs, err := f.store.List()
	if err != nil {
		f.t.Fatal(err)
	}
	out := recs[:0:0]
	for _, r := range recs {
		if !r.Lease { // leases are in-flight markers, not records
			out = append(out, r)
		}
	}
	return out
}

// (a) After two successful updates only the current and previous images
// remain: the first-superseded image is removed, the second is kept.
func TestCleanup_TwoUpdatesLeaveCurrentAndPrevious(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	f := newCleanupFixture(t, a, b, c)
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("update 1: %+v", res)
	}
	f.fd.listed = []docker.Container{{ID: "c1", Name: "sonarr", ImageID: b}}
	if removed, err := f.u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 {
		t.Fatalf("after one update: removed=%v err=%v; the previous image is the rollback image", removed, err)
	}
	if res := f.update("c1"); res.Outcome != OutcomeApplied {
		t.Fatalf("update 2: %+v", res)
	}
	f.fd.listed = []docker.Container{{ID: "c2", Name: "sonarr", ImageID: c}}
	removed, err := f.u.CleanupSupersededImages(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != a {
		t.Fatalf("removed = %v, want only the first-superseded image %s", removed, a)
	}
	if got := f.fd.removedImages; len(got) != 1 || got[0] != a {
		t.Errorf("RemoveImage calls = %v", got)
	}
	recs := f.records()
	if len(recs) != 1 || recs[0].ImageID != b {
		t.Fatalf("records = %+v, want only the previous image", recs)
	}
}

func seedStore(t *testing.T, recs ...SupersededImage) *ImageCleanupStore {
	t.Helper()
	s := NewImageCleanupStore(t.TempDir())
	for _, r := range recs {
		if err := s.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

var t0 = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func rec(container, image string, min int) SupersededImage {
	return SupersededImage{Container: container, ImageID: image, SupersededAt: t0.Add(time.Duration(min) * time.Minute)}
}

func sweeper(store ImageCleanupStorer, listed ...docker.Container) (*Updater, *fakeDocker) {
	fd := &fakeDocker{listed: listed}
	return &Updater{Docker: fd, ImageCleanup: store}, fd
}

// (b) An image another container uses is never removed, running or stopped.
func TestCleanup_SharedImageInUseKept(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1), rec("radarr", c, 0), rec("radarr", b, 1))
	// a: used by a running container; c: used by a STOPPED container.
	u, fd := sweeper(store,
		docker.Container{ID: "1", Name: "other", ImageID: a, State: "running"},
		docker.Container{ID: "2", Name: "parked", ImageID: c, State: "exited"},
		docker.Container{ID: "3", Name: "sonarr", ImageID: b, State: "running"})
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("removed=%v calls=%v err=%v; in-use images must stay", removed, fd.removedImages, err)
	}
}

// ListContainers is asked for ALL containers, not only running ones.
func TestCleanup_ListsAllContainers(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1))
	var sawAll bool
	u := &Updater{Docker: &listAllSpy{fakeDocker: &fakeDocker{}, all: &sawAll}, ImageCleanup: store}
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !sawAll {
		t.Error("ListContainers(all=false): stopped, created and held containers would be missed")
	}
}

type listAllSpy struct {
	*fakeDocker
	all *bool
}

func (l *listAllSpy) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	*l.all = all
	return l.fakeDocker.ListContainers(ctx, all)
}

// (c) An image that is another container's newest record (its rollback
// image) is never removed, even when it is an older record of this one.
func TestCleanup_OtherContainersRollbackImageKept(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1), rec("radarr", a, 5))
	u, fd := sweeper(store, docker.Container{ID: "1", Name: "sonarr", ImageID: c})
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v; %s is radarr's rollback image", removed, err, a)
	}
}

// (d) A rolled-back update records nothing and removes nothing for its
// container. Two older records are seeded so the skip is what protects them:
// without it both would be removed.
func TestCleanup_RolledBackUpdateRecordsNothing(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	f := newCleanupFixture(t, a, b, c)
	for _, id := range []string{imgID("7"), imgID("8")} {
		if err := f.store.Put(rec("sonarr", id, 0)); err != nil {
			t.Fatal(err)
		}
	}
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("update 1: %+v", res)
	}
	f.fd.failurePoints = map[string]error{"start:c2": errors.New("oom")}
	res := f.update("c1")
	if res.Outcome == OutcomeApplied {
		t.Fatalf("update 2 must fail: %+v", res)
	}
	recs := f.records()
	if len(recs) != 3 || recs[2].ImageID != a {
		t.Fatalf("records = %+v, want the two seeded and the first update's", recs)
	}
	f.fd.listed = []docker.Container{{ID: "c1", Name: "sonarr", ImageID: b}}
	removed, err := f.u.CleanupSupersededImages(context.Background(), map[string]bool{"sonarr": true})
	if err != nil || len(removed) != 0 || len(f.fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	// Without the skip the two older images would go: the skip is what held them.
	removed, err = f.u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 3-1 {
		t.Fatalf("without skip: removed=%v err=%v, want the two older images", removed, err)
	}
}

// (e) A retained snapshot protects its image until its retention record is
// removed; the next sweep then removes it.
func TestCleanup_RetainedSnapshotProtectsImage(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	retStore := NewRetentionStore(t.TempDir())
	if err := retStore.Put(RetainedSnapshot{Container: "sonarr", SnapshotID: "snap-1", Backend: "fake", RetainedAt: t0}); err != nil {
		t.Fatal(err)
	}
	older := rec("sonarr", a, 0)
	older.SnapshotID, older.Backend = "snap-1", "fake"
	store := seedStore(t, older, rec("sonarr", b, 1))
	u, fd := sweeper(store, docker.Container{ID: "1", Name: "sonarr", ImageID: imgID("c")})
	u.Retention = retStore
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 {
		t.Fatalf("removed=%v err=%v while the snapshot exists", removed, err)
	}
	if err := retStore.Remove("fake", "", "snap-1"); err != nil {
		t.Fatal(err)
	}
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 1 || removed[0] != a {
		t.Fatalf("removed=%v err=%v, want %s once the snapshot is released", removed, err, a)
	}
	_ = fd

	// With no Retention store a record that names a snapshot stays.
	store2 := seedStore(t, older, rec("sonarr", b, 1))
	u2, _ := sweeper(store2)
	if removed, err := u2.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 {
		t.Fatalf("no retention store: removed=%v err=%v", removed, err)
	}
}

// A real update with a retained snapshot records the snapshot fields.
func TestCleanup_RecordCarriesSnapshotFields(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	f := newCleanupFixture(t, a, b)
	f.u.Snapshots = &fakeSnapshotBackend{}
	f.u.Retention = NewRetentionStore(t.TempDir())
	res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeApplied || !res.SnapshotRetained {
		t.Fatalf("res = %+v", res)
	}
	recs := f.records()
	if len(recs) != 1 || recs[0].SnapshotID != res.SnapshotID || recs[0].Backend != "fake" {
		t.Fatalf("records = %+v", recs)
	}
}

// (f) A conflict keeps the record; not-found drops it; other errors keep it
// and the sweep continues.
func TestCleanup_RemoveImageResults(t *testing.T) {
	a, b, c, d := imgID("a"), imgID("b"), imgID("c"), imgID("d")
	store := seedStore(t, rec("x", a, 0), rec("x", b, 1), rec("x", c, 2), rec("x", d, 3))
	u, fd := sweeper(store)
	fd.imageErrs = map[string]error{
		a: fmt.Errorf("wrap: %w", docker.ErrImageConflict),
		b: docker.ErrImageNotFound,
		c: errors.New("daemon hiccup"),
	}
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 0 {
		t.Errorf("removed = %v; not-found is not a removal we did", removed)
	}
	if len(fd.removedImages) != 3 {
		t.Errorf("calls = %v, want all three candidates tried", fd.removedImages)
	}
	ids := map[string]bool{}
	for _, r := range store2List(t, store) {
		ids[r.ImageID] = true
	}
	if !ids[a] || ids[b] || !ids[c] || !ids[d] {
		t.Errorf("records left = %v, want a, c, d", ids)
	}
}

func store2List(t *testing.T, s *ImageCleanupStore) []SupersededImage {
	t.Helper()
	l, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// errStore fails the chosen call.
type errStore struct {
	ImageCleanupStorer
	listErr error
}

func (e errStore) List() ([]SupersededImage, error) {
	if e.listErr != nil {
		return nil, e.listErr
	}
	return e.ImageCleanupStorer.List()
}

type errRetention struct{}

func (errRetention) Put(RetainedSnapshot) error          { return nil }
func (errRetention) List() ([]RetainedSnapshot, error)   { return nil, errors.New("boom") }
func (errRetention) Remove(string, string, string) error { return nil }

// (g) Store, ListContainers and Retention errors remove nothing.
func TestCleanup_ErrorsRemoveNothing(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	mk := func() *ImageCleanupStore { return seedStore(t, rec("x", a, 0), rec("x", b, 1)) }

	u, fd := sweeper(errStore{ImageCleanupStorer: mk(), listErr: errors.New("corrupt")})
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err == nil || len(fd.removedImages) != 0 {
		t.Errorf("store error: err=%v calls=%v", err, fd.removedImages)
	}

	u, fd = sweeper(mk())
	fd.failurePoints = map[string]error{"list": errors.New("daemon down")}
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err == nil || len(fd.removedImages) != 0 {
		t.Errorf("ListContainers error: err=%v calls=%v", err, fd.removedImages)
	}

	u, fd = sweeper(mk())
	u.Retention = errRetention{}
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err == nil || len(fd.removedImages) != 0 {
		t.Errorf("Retention error: err=%v calls=%v", err, fd.removedImages)
	}
}

// (h) A container in skip keeps all its records, and an image it shares.
func TestCleanup_SkipKeepsContainersRecords(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1), rec("radarr", a, 0), rec("radarr", c, 1))
	u, fd := sweeper(store)
	removed, err := u.CleanupSupersededImages(context.Background(), map[string]bool{"sonarr": true})
	if err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v; %s is a skipped container's image", removed, err, a)
	}
	if got := len(store2List(t, store)); got != 4 {
		t.Errorf("records = %d, want 4", got)
	}
	// Without the skip the shared image goes.
	removed, err = u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 1 || removed[0] != a {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
}

// (i) A new container on the old image (or an unreadable new container)
// records nothing.
func TestCleanup_NoRecordWhenImageUnchanged(t *testing.T) {
	a := imgID("a")
	f := newCleanupFixture(t, a, a)
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("res = %+v", res)
	}
	if recs := f.records(); len(recs) != 0 {
		t.Errorf("recorded %+v although the image did not change", recs)
	}
	// The new container's inspect fails: nothing recorded either.
	f2 := newCleanupFixture(t, a, imgID("b"))
	f2.fd.failurePoints = map[string]error{}
	// The last list before the old container goes is the dependents re-list;
	// a probe run tells how many lists a plain update makes.
	probe := newCleanupFixture(t, a, imgID("b"))
	probe.update("old-id")
	f2.u.Docker = &inspectFailsForNew{imgDocker: f2.fd, armAt: probe.fd.listCalls}
	if res := f2.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("res = %+v", res)
	}
	if recs := f2.records(); len(recs) != 0 {
		t.Errorf("recorded %+v with an unreadable new container", recs)
	}
}

// inspectFailsForNew fails every inspect of the new container once the
// dependents re-list (just before step 8), i.e. exactly the inspect of the
// new container the recorder makes.
type inspectFailsForNew struct {
	*imgDocker
	armAt int
	armed bool
}

func (d *inspectFailsForNew) ListContainers(ctx context.Context, all bool) ([]docker.Container, error) {
	cs, err := d.imgDocker.ListContainers(ctx, all)
	if d.listCalls >= d.armAt {
		d.armed = true
	}
	return cs, err
}

func (d *inspectFailsForNew) InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error) {
	if d.armed && id != "old-id" {
		return nil, errors.New("inspect failed")
	}
	return d.imgDocker.InspectContainer(ctx, id)
}

// A store error on record is a warning, never a failed update.
type putFails struct{ ImageCleanupStorer }

func (putFails) Put(SupersededImage) error { return errors.New("disk full") }

func TestCleanup_RecordErrorIsWarningOnly(t *testing.T) {
	f := newCleanupFixture(t, imgID("a"), imgID("b"))
	f.u.ImageCleanup = putFails{f.store}
	res := f.update("old-id")
	if res.Outcome != OutcomeApplied || res.Err != nil {
		t.Fatalf("res = %+v", res)
	}
	var warned bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "image cleanup") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("warnings = %v", res.Warnings)
	}
}

// With no ImageCleanup the feature is off: no extra inspect, no records.
func TestCleanup_OffByDefault(t *testing.T) {
	f := newCleanupFixture(t, imgID("a"), imgID("b"))
	f.u.ImageCleanup = nil
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatal(res)
	}
	if removed, err := f.u.CleanupSupersededImages(context.Background(), nil); err != nil || removed != nil {
		t.Errorf("removed=%v err=%v", removed, err)
	}
}

func TestCleanup_CapsRecordsWithoutRemovingImages(t *testing.T) {
	var recs []SupersededImage
	for i := 0; i < 25; i++ {
		recs = append(recs, rec("x", imgID(string(rune('a'+i%26))), i))
	}
	store := seedStore(t, recs...)
	u, fd := sweeper(store)
	// every image is "in use" so nothing is removed, only trimmed
	for _, r := range recs {
		fd.listed = append(fd.listed, docker.Container{ImageID: r.ImageID})
	}
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(fd.removedImages) != 0 {
		t.Errorf("trim removed images: %v", fd.removedImages)
	}
	got := store2List(t, store)
	if len(got) != maxSupersededPerContainer {
		t.Fatalf("records = %d, want %d", len(got), maxSupersededPerContainer)
	}
	if !got[0].SupersededAt.Equal(recs[5].SupersededAt) {
		t.Errorf("kept the wrong end: first = %v", got[0].SupersededAt)
	}
}

func TestCleanup_ContextCancelled(t *testing.T) {
	store := seedStore(t, rec("x", imgID("a"), 0), rec("x", imgID("b"), 1))
	u, fd := sweeper(store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A cancelled context gives up waiting for the apply lock: an error, and
	// nothing removed.
	if _, err := u.CleanupSupersededImages(ctx, nil); err == nil {
		t.Fatal("want an error from a cancelled sweep")
	}
	if len(fd.removedImages) != 0 {
		t.Errorf("removed after cancel: %v", fd.removedImages)
	}
}

func TestCleanup_Budget(t *testing.T) {
	old := imageCleanupBudget
	imageCleanupBudget = -time.Second
	defer func() { imageCleanupBudget = old }()
	store := seedStore(t, rec("x", imgID("a"), 0), rec("x", imgID("b"), 1))
	u, fd := sweeper(store)
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(fd.removedImages) != 0 {
		t.Errorf("removed past the budget: %v", fd.removedImages)
	}
}

// --- store ------------------------------------------------------------------

func TestImageCleanupStore_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := NewImageCleanupStore(dir)
	if l, err := s.List(); err != nil || len(l) != 0 {
		t.Fatalf("empty: %v %v", l, err)
	}
	r2 := rec("a", imgID("b"), 2)
	r2.SnapshotID, r2.Backend, r2.Identity = "s", "fake", "id"
	for _, r := range []SupersededImage{r2, rec("a", imgID("c"), 1), rec("b", imgID("c"), 3)} {
		if err := s.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	l, err := NewImageCleanupStore(dir).List()
	r2.Seq = 1 // order is the store's assignment order, not the timestamp
	if err != nil || len(l) != 3 || l[0] != r2 || l[1].Seq != 2 || l[2].Seq != 3 {
		t.Fatalf("list = %+v err %v", l, err)
	}
	if err := s.RemoveImages([]string{imgID("c")}); err != nil {
		t.Fatal(err)
	}
	if l, _ = s.List(); len(l) != 1 || l[0] != r2 {
		t.Fatalf("after RemoveImages: %+v", l)
	}
	if err := s.Put(rec("z", imgID("d"), 0)); err != nil {
		t.Fatal(err)
	}
	if l, _ = s.List(); len(l) != 2 || l[1].Seq != 4 {
		t.Fatalf("Seq must keep growing: %+v", l)
	}
	if err := s.RemoveImages([]string{imgID("d")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Drop([]SupersededImage{r2}); err != nil {
		t.Fatal(err)
	}
	if l, _ = s.List(); len(l) != 0 {
		t.Fatalf("after Drop: %+v", l)
	}
	if err := s.Put(SupersededImage{}); err == nil {
		t.Error("empty record accepted")
	}
	fi, err := os.Stat(filepath.Join(dir, imageCleanupFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v err %v, want 0600", fi.Mode(), err)
	}
}

func TestImageCleanupStore_CorruptAndVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, imageCleanupFile)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewImageCleanupStore(dir)
	if _, err := s.List(); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("corrupt file: %v", err)
	}
	if err := s.Put(rec("a", imgID("a"), 0)); err == nil {
		t.Error("Put over a corrupt file succeeded: that would reset it")
	}
	if b, _ := os.ReadFile(path); string(b) != "{not json" {
		t.Errorf("corrupt file was overwritten: %q", b)
	}
	if err := os.WriteFile(path, []byte(`{"version":99,"images":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("future version: %v", err)
	}
}

func TestImageCleanupStore_ConcurrentPuts(t *testing.T) {
	s := NewImageCleanupStore(t.TempDir())
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// separate store values share only the lock file
			if err := NewImageCleanupStore(filepath.Dir(s.path)).Put(rec("c", imgID(string(rune('a'+i))), i)); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if l, err := s.List(); err != nil || len(l) != 20 {
		t.Fatalf("lost writes: %d %v", len(l), err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.path), imageCleanupLock)); err != nil {
		t.Errorf("lock file: %v", err)
	}
}

// --- review hardening --------------------------------------------------------

// A wall clock that steps back between updates must not demote the real
// rollback image: order is the store's Seq, not SupersededAt.
func TestCleanup_ClockGoingBackwardsKeepsRollbackImage(t *testing.T) {
	a, b, c, d := imgID("a"), imgID("b"), imgID("c"), imgID("d")
	f := newCleanupFixture(t, a, b, c, d)
	// Every record is stamped an hour EARLIER than the last (the updater's
	// own clock must keep running for the health wait).
	f.u.ImageCleanup = &backwardsClock{ImageCleanupStorer: f.store}
	// Update 1 is on the original container; the next ones on each new one.
	for _, id := range []string{"old-id", "c1", "c2"} {
		if res := f.update(id); res.Outcome != OutcomeApplied {
			t.Fatalf("update %s: %+v", id, res)
		}
	}
	recs := f.records()
	if len(recs) != 3 || !recs[0].SupersededAt.After(recs[2].SupersededAt) {
		t.Fatalf("test setup: the clock must have gone backwards: %+v", recs)
	}
	f.fd.listed = []docker.Container{{ID: "c3", Name: "sonarr", ImageID: d}}
	removed, err := f.u.CleanupSupersededImages(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 || removed[0] != a || removed[1] != b {
		t.Fatalf("removed = %v, want %s and %s; %s is the true rollback image", removed, a, b, c)
	}
	if l := f.records(); len(l) != 1 || l[0].ImageID != c {
		t.Fatalf("records = %+v", l)
	}
}

type backwardsClock struct {
	ImageCleanupStorer
	n int
}

func (b *backwardsClock) Put(r SupersededImage) error {
	b.n++
	r.SupersededAt = t0.Add(-time.Duration(b.n) * time.Hour)
	return b.ImageCleanupStorer.Put(r)
}

// orderStore logs the moment the records are read.
type orderStore struct {
	ImageCleanupStorer
	log *[]string
}

func (o orderStore) List() ([]SupersededImage, error) {
	*o.log = append(*o.log, "records")
	return o.ImageCleanupStorer.List()
}

// The sweep lists the containers BEFORE it reads the records, so an image
// unused at list time was already recorded by the updater that dropped it.
func TestCleanup_ListsContainersBeforeReadingRecords(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	var log []string
	store := orderStore{seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1)), &log}
	fd := &fakeDocker{}
	fd.hook = func(op string) { log = append(log, op) }
	u := &Updater{Docker: fd, ImageCleanup: store}
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(log) < 2 || log[0] != "list" || log[1] != "records" {
		t.Fatalf("order = %v, want list then records", log)
	}
}

// The updater records the superseded image BEFORE it removes the old
// container.
func TestCleanup_RecordedBeforeOldContainerRemoved(t *testing.T) {
	f := newCleanupFixture(t, imgID("a"), imgID("b"))
	var recordedAtRemove int = -1
	f.u.Docker = &removeSpy{imgDocker: f.fd, onRemove: func(id string) {
		if id == "old-id" {
			recordedAtRemove = len(f.records())
		}
	}}
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatal(res)
	}
	if recordedAtRemove != 1 {
		t.Fatalf("records when the old container was removed = %d, want 1", recordedAtRemove)
	}
}

type removeSpy struct {
	*imgDocker
	onRemove func(string)
}

func (r *removeSpy) RemoveContainer(ctx context.Context, id string, force bool) error {
	r.onRemove(id)
	return r.imgDocker.RemoveContainer(ctx, id, force)
}

// A failed rollback pins the image behind its (forever-retained) snapshot.
func TestCleanup_FailedRollbackPinsImage(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	f := newCleanupFixture(t, a, b)
	f.u.Snapshots = &fakeSnapshotBackend{}
	f.fd.failurePoints = map[string]error{"start:c1": errors.New("oom"), "remove:c1": errors.New("busy")}
	res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeRollbackFailed || res.SnapshotID == "" {
		t.Fatalf("setup: %+v", res)
	}
	recs := f.records()
	if len(recs) != 1 || !recs[0].Pinned || recs[0].ImageID != a || recs[0].Container != "sonarr" ||
		recs[0].SnapshotID != res.SnapshotID || recs[0].Backend != "fake" {
		t.Fatalf("records = %+v, want one pinned record for %s", recs, a)
	}
	// A clean rollback that restored the snapshot KEEPS it (nothing destroys
	// or retains it), so it pins the image too.
	g := newCleanupFixture(t, a, b)
	g.u.Snapshots = &fakeSnapshotBackend{}
	g.fd.failurePoints = map[string]error{"start:c1": errors.New("oom")}
	if r := g.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"}); r.Outcome == OutcomeRollbackFailed {
		t.Fatalf("setup: %+v", r)
	}
	if l := g.records(); len(l) != 1 || !l[0].Pinned || l[0].ImageID != a {
		t.Fatalf("clean rollback with a kept snapshot must pin %s, got %+v", a, l)
	}
}

// Pinned records protect their image, are never "the newest", never
// candidates and never trimmed by the cap.
func TestCleanup_PinnedRecordsAreNeverRemovedOrCounted(t *testing.T) {
	a, b, p := imgID("a"), imgID("b"), imgID("9")
	pin := rec("sonarr", p, 0)
	pin.Pinned = true
	// The pinned record is the LAST put: if it counted as the newest, b
	// would be a candidate.
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1), pin)
	u, fd := sweeper(store, docker.Container{ID: "1", Name: "sonarr", ImageID: imgID("c")})
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 1 || removed[0] != a {
		t.Fatalf("removed=%v err=%v, want only %s (b is the rollback image, p is pinned)", removed, err, a)
	}
	_ = fd

	// Another container's older record of the pinned image does not remove it.
	store2 := seedStore(t, pin, rec("radarr", p, 1), rec("radarr", b, 2))
	u2, fd2 := sweeper(store2)
	if removed, err := u2.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd2.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v; the pinned image must stay", removed, err)
	}

	// The cap never trims a pinned record, and a pinned record is not
	// counted against it.
	var recs []SupersededImage
	recs = append(recs, pin)
	for i := 0; i < 22; i++ {
		recs = append(recs, rec("sonarr", imgID(string(rune('a'+i%6))), i))
	}
	store3 := seedStore(t, recs...)
	u3, fd3 := sweeper(store3)
	for _, r := range recs {
		fd3.listed = append(fd3.listed, docker.Container{ImageID: r.ImageID})
	}
	if _, err := u3.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	got := store2List(t, store3)
	if len(got) != maxSupersededPerContainer+1 || !got[0].Pinned {
		t.Fatalf("records = %d (first pinned=%v), want %d with the pinned one kept", len(got), got[0].Pinned, maxSupersededPerContainer+1)
	}
}

// A retention record names the image: it is protected even when its cleanup
// record carries no snapshot fields. A legacy retention record without an
// image blocks every removal until it expires.
func TestCleanup_RetentionImageProtectsAndLegacyBlocks(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	ret := NewRetentionStore(t.TempDir())
	if err := ret.Put(RetainedSnapshot{Container: "sonarr", SnapshotID: "s1", Backend: "fake", RetainedAt: t0, Image: a}); err != nil {
		t.Fatal(err)
	}
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1))
	u, fd := sweeper(store, docker.Container{ID: "1", Name: "sonarr", ImageID: imgID("c")})
	u.Retention = ret
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 {
		t.Fatalf("removed=%v err=%v; %s is behind a retained snapshot", removed, err, a)
	}

	// A legacy record (no Image): nothing is removed, one Info line logged.
	other := seedStore(t, rec("radarr", imgID("d"), 0), rec("radarr", imgID("e"), 1))
	ret2 := NewRetentionStore(t.TempDir())
	if err := ret2.Put(RetainedSnapshot{Container: "x", SnapshotID: "old", Backend: "fake", RetainedAt: t0}); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	u2 := &Updater{Docker: &fakeDocker{}, ImageCleanup: other, Retention: ret2, Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	if removed, err := u2.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 {
		t.Fatalf("legacy: removed=%v err=%v", removed, err)
	}
	if n := strings.Count(logs.String(), "before image tracking"); n != 1 || !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "x/old") {
		t.Fatalf("want one Warn line naming x/old, got %d: %s", n, logs.String())
	}
	if err := ret2.Remove("fake", "", "old"); err != nil {
		t.Fatal(err)
	}
	if removed, err := u2.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 1 {
		t.Fatalf("after the legacy record expired: removed=%v err=%v", removed, err)
	}
	_ = fd
}

// The cap never trims a record a retained snapshot protects.
func TestCleanup_CapKeepsRetentionProtectedRecords(t *testing.T) {
	ret := NewRetentionStore(t.TempDir())
	var recs []SupersededImage
	for i := 0; i < 25; i++ {
		recs = append(recs, rec("x", imgID(string(rune('a' + i%6)))[:len("sha256:")]+strings.Repeat(fmt.Sprintf("%x", i%16), 63)+fmt.Sprintf("%x", i/16), i))
	}
	// Record 0 is held by snapshot (matching fields); record 1 only by an
	// image named in a retention record.
	recs[0].SnapshotID, recs[0].Backend = "s0", "fake"
	if err := ret.Put(RetainedSnapshot{Container: "x", SnapshotID: "s0", Backend: "fake", RetainedAt: t0, Image: recs[0].ImageID}); err != nil {
		t.Fatal(err)
	}
	if err := ret.Put(RetainedSnapshot{Container: "x", SnapshotID: "s1", Backend: "fake", RetainedAt: t0, Image: recs[1].ImageID}); err != nil {
		t.Fatal(err)
	}
	// Written straight to the file: Put itself trims unreferenced records
	// beyond the cap (TestImageCleanupStore_PutTrimsOnlyUnreferenced).
	store := NewImageCleanupStore(t.TempDir())
	if err := store.update(func(d *imageCleanupDoc) {
		for _, r := range recs {
			appendRecord(d, &r)
		}
	}); err != nil {
		t.Fatal(err)
	}
	u, fd := sweeper(store)
	u.Retention = ret
	for _, r := range recs {
		fd.listed = append(fd.listed, docker.Container{ImageID: r.ImageID})
	}
	if _, err := u.CleanupSupersededImages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	got := store2List(t, store)
	if len(got) != 25-3 { // 5 beyond the cap, 2 of them protected
		t.Fatalf("records = %d, want 22", len(got))
	}
	if got[0].ImageID != recs[0].ImageID || got[1].ImageID != recs[1].ImageID {
		t.Errorf("a retention-protected record was trimmed: %+v", got[:2])
	}
}

// retainSnapshot stores the superseded image on the retention record.
func TestCleanup_RetentionRecordCarriesImage(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	f := newCleanupFixture(t, a, b)
	f.u.Snapshots = &fakeSnapshotBackend{}
	ret := NewRetentionStore(t.TempDir())
	f.u.Retention = ret
	res := f.u.ApplyWithOptions(context.Background(), "old-id", "example.com/sonarr:next", ApplyOptions{SnapshotTarget: "tank/data/sonarr", SnapshotLabel: "pre"})
	if res.Outcome != OutcomeApplied || !res.SnapshotRetained {
		t.Fatalf("res = %+v", res)
	}
	l, err := ret.List()
	if err != nil || len(l) != 1 || l[0].Image != a {
		t.Fatalf("retention records = %+v err %v, want Image %s", l, err, a)
	}
}

// Image IDs compare after normalisation; a container with no image ID makes
// the pass remove nothing.
func TestCleanup_NormalisesImageIDs(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	// a is in use but reported as upper-case bare hex.
	store := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1))
	u, fd := sweeper(store, docker.Container{ID: "1", Name: "x", ImageID: strings.ToUpper(strings.TrimPrefix(a, "sha256:"))})
	if removed, err := u.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v; the bare upper-case id is %s", removed, err, a)
	}
	// A record put as bare hex matches a prefixed container ID.
	store2 := seedStore(t, rec("sonarr", strings.TrimPrefix(a, "sha256:"), 0), rec("sonarr", b, 1))
	u2, fd2 := sweeper(store2, docker.Container{ID: "1", Name: "x", ImageID: a})
	if removed, err := u2.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd2.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	// An unreadable (empty) container image ID blocks the whole pass.
	store3 := seedStore(t, rec("sonarr", a, 0), rec("sonarr", b, 1))
	u3, fd3 := sweeper(store3, docker.Container{ID: "1", Name: "mystery"})
	if removed, err := u3.CleanupSupersededImages(context.Background(), nil); err != nil || len(removed) != 0 || len(fd3.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	if normImageID("  ABC ") != "abc" || normImageID("sha256:"+strings.Repeat("A", 64)) != "sha256:"+strings.Repeat("a", 64) {
		t.Error("normImageID")
	}
}

// A daemon answer that only untagged the image keeps the records.
func TestCleanup_NotDeletedKeepsRecords(t *testing.T) {
	a, b := imgID("a"), imgID("b")
	store := seedStore(t, rec("x", a, 0), rec("x", b, 1))
	u, fd := sweeper(store)
	fd.imageErrs = map[string]error{a: fmt.Errorf("wrap: %w", docker.ErrImageNotDeleted)}
	removed, err := u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 0 {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	if got := store2List(t, store); len(got) != 2 {
		t.Fatalf("records = %+v, want both kept", got)
	}
}

// The sweep takes the apply lock (U10i): while an update holds it, the sweep
// waits, and gives up with its context, removing nothing.
func TestCleanup_SweepWaitsForApplyLock(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	f := newCleanupFixture(t, a, b, c)
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("update 1: %+v", res)
	}
	if res := f.update("c1"); res.Outcome != OutcomeApplied {
		t.Fatalf("update 2: %+v", res)
	}
	f.fd.listed = []docker.Container{{ID: "c2", Name: "sonarr", ImageID: c}}
	applySem <- struct{}{} // an update is running
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	removed, err := f.u.CleanupSupersededImages(ctx, nil)
	<-applySem
	if err == nil || len(removed) != 0 {
		t.Fatalf("sweep ran under a held apply lock: removed=%v err=%v", removed, err)
	}
	removed, err = f.u.CleanupSupersededImages(context.Background(), nil)
	if err != nil || len(removed) != 1 || removed[0] != a {
		t.Fatalf("after the lock is free: removed=%v err=%v, want [%s]", removed, err, a)
	}
}
