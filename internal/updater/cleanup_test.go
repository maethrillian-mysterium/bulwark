package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ranklancer/bulwark/internal/docker"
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
	return recs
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

// (d) A rolled-back update records nothing and removes nothing.
func TestCleanup_RolledBackUpdateRecordsNothing(t *testing.T) {
	a, b, c := imgID("a"), imgID("b"), imgID("c")
	f := newCleanupFixture(t, a, b, c)
	if res := f.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("update 1: %+v", res)
	}
	f.fd.failurePoints = map[string]error{"start:c2": errors.New("oom")}
	res := f.update("c1")
	if res.Outcome == OutcomeApplied {
		t.Fatalf("update 2 must fail: %+v", res)
	}
	recs := f.records()
	if len(recs) != 1 || recs[0].ImageID != a {
		t.Fatalf("records = %+v, want only the first update's", recs)
	}
	f.fd.listed = []docker.Container{{ID: "c1", Name: "sonarr", ImageID: b}}
	removed, err := f.u.CleanupSupersededImages(context.Background(), map[string]bool{"sonarr": true})
	if err != nil || len(removed) != 0 || len(f.fd.removedImages) != 0 {
		t.Fatalf("removed=%v err=%v", removed, err)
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
	f2.u.Docker = &inspectFailsForNew{imgDocker: f2.fd}
	if res := f2.update("old-id"); res.Outcome != OutcomeApplied {
		t.Fatalf("res = %+v", res)
	}
	if recs := f2.records(); len(recs) != 0 {
		t.Errorf("recorded %+v with an unreadable new container", recs)
	}
}

// inspectFailsForNew fails every inspect once the old container was removed
// (step 8), i.e. exactly the inspect of the new container the recorder makes.
type inspectFailsForNew struct {
	*imgDocker
	armed bool
}

func (d *inspectFailsForNew) RemoveContainer(ctx context.Context, id string, force bool) error {
	d.armed = true
	return d.imgDocker.RemoveContainer(ctx, id, force)
}

func (d *inspectFailsForNew) InspectContainer(ctx context.Context, id string) (*docker.ContainerInspect, error) {
	if d.armed {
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
	if _, err := u.CleanupSupersededImages(ctx, nil); err != nil {
		t.Fatal(err)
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
	if err != nil || len(l) != 3 || l[0].ImageID != imgID("c") || l[1] != r2 {
		t.Fatalf("list = %+v err %v", l, err)
	}
	if err := s.RemoveImages([]string{imgID("c")}); err != nil {
		t.Fatal(err)
	}
	if l, _ = s.List(); len(l) != 1 || l[0] != r2 {
		t.Fatalf("after RemoveImages: %+v", l)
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
