package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
)

// ErrDependentsUnverifiable is wrapped into Result.Err (with
// Result.DependentsBlocked set) when the containers sharing the target's
// network namespace (network_mode: container:X / service:X) cannot all be
// found and prepared for re-attachment. Nothing was touched.
var ErrDependentsUnverifiable = errors.New("shared-network dependents cannot be verified")

// ErrOwnNetnsParent is wrapped (together with ErrDependentsUnverifiable) when
// the target is bulwark's own container or shares bulwark's network namespace.
var ErrOwnNetnsParent = errors.New("bulwark's own container (or one sharing its network namespace)")

// DependentResult records one shared-network dependent that was recreated
// onto the updated container's network namespace.
type DependentResult struct {
	Name string
	// OldID is the dependent's container ID before the update, NewID after.
	OldID string
	NewID string
	// Restarted is true when the dependent was running and was started
	// again (and passed its health wait) on the new network namespace.
	Restarted bool
	// OldNotRemoved is true when the preserved "<Name>-bulwark-old" could
	// not be removed after the update: remove it by hand; until then
	// updates of the parent are held.
	OldNotRemoved bool
}

// netDependent is a container that joins the target's network namespace.
// Its netns dies with the target, and the engine cannot restart it against a
// removed parent, so it must be recreated against the new parent's ID.
type netDependent struct {
	name    string
	oldID   string
	running bool
	// wasRunning is the dependent's state BEFORE the parent stop (pre-flight
	// or the pre-stop re-list, whichever saw it running). A dependent whose
	// process exits when its network dies is observed stopped afterwards; the
	// intent to run does not come from that observation, which may only raise it.
	wasRunning bool
	insp       *docker.ContainerInspect
	cfg        docker.CreateContainerConfig

	healthTimeout time.Duration // the dependent's own bulwark.health.timeout; 0 = default
	restartCount  int           // RestartCount at the pre-flight: a higher one later means a restart since
	startedAt     time.Time     // StartedAt at the pre-flight: a different one later means a restart since

	touched     bool   // a stop or rename was attempted: d.running is its live state from then
	preserved   string // name the old container is to be (or was) renamed to
	createTried bool   // a create was attempted; its ack may have been lost
	newID       string // new container, once created
	undoBad     bool   // undo failed: its old container must not be restarted
}

// netnsMountRe matches the per-container files the engine bind-mounts into
// every container; for a container joined to another's network namespace
// they are the PARENT's files.
var netnsMountRe = regexp.MustCompile(`/containers/([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)`)

// readNetnsOwner returns the ID of the container that owns the network
// namespace this process runs in, from procRoot/self/mountinfo; "" when not
// in a container or unreadable (no refusal then).
func readNetnsOwner(procRoot string) string {
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "mountinfo")) // #nosec G304 -- procRoot is "/proc" in production; only tests set another root
	if err != nil {
		return ""
	}
	if m := netnsMountRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

var (
	hostNetnsOnce  sync.Once
	hostNetnsOwner string
)

// netnsOwnerID is the owner of bulwark's own network namespace, computed
// once. procRoot overrides /proc for tests (uncached).
func (u *Updater) netnsOwnerID() string {
	if u.procRoot != "" {
		return readNetnsOwner(u.procRoot)
	}
	hostNetnsOnce.Do(func() { hostNetnsOwner = readNetnsOwner("/proc") })
	return hostNetnsOwner
}

// CheckDependents runs the read-only shared-network pre-flight for a
// container: nil when an update could proceed as far as its dependents go.
// Used by dry runs to report a parent that would be held.
func (u *Updater) CheckDependents(ctx context.Context, containerID string) error {
	insp, err := u.Docker.InspectContainer(ctx, containerID)
	if err != nil {
		return fmt.Errorf("%w: inspect: %v", ErrDependentsUnverifiable, err)
	}
	if insp == nil {
		// Not a dependents problem: the real run reports a missing container
		// itself, at its own inspect.
		return nil
	}
	_, err = u.findDependents(ctx, insp)
	return err
}

// networkModeOf extracts HostConfig.NetworkMode from a container inspect.
func networkModeOf(insp *docker.ContainerInspect) string {
	var hc struct {
		NetworkMode string `json:"NetworkMode"`
	}
	if insp != nil && len(insp.HostConfig) > 0 {
		_ = json.Unmarshal(insp.HostConfig, &hc)
	}
	return hc.NetworkMode
}

// joinsNetworkOf reports whether mode attaches to the container with the
// given id or name.
func joinsNetworkOf(mode, id, name string) bool {
	ref, ok := strings.CutPrefix(mode, "container:")
	if !ok || ref == "" {
		return false
	}
	return ref == id || (name != "" && ref == name)
}

// withNetworkMode returns cfg with HostConfig.NetworkMode set to mode.
func withNetworkMode(cfg docker.CreateContainerConfig, mode string) (docker.CreateContainerConfig, error) {
	hc := map[string]json.RawMessage{}
	if len(cfg.HostConfig) > 0 && string(cfg.HostConfig) != "null" {
		if err := json.Unmarshal(cfg.HostConfig, &hc); err != nil {
			return cfg, fmt.Errorf("decode HostConfig: %w", err)
		}
	}
	m, _ := json.Marshal(mode)
	hc["NetworkMode"] = m
	b, err := json.Marshal(hc)
	if err != nil {
		return cfg, fmt.Errorf("encode HostConfig: %w", err)
	}
	cfg.HostConfig = b
	return cfg, nil
}

// findDependents lists every container that shares parent's network
// namespace and prepares its re-creation up front, before the parent is
// touched. It fails closed: any doubt returns ErrDependentsUnverifiable.
//
// Crash recovery: the apply journal records the dependents and enters
// "repointing" before any is recreated. A crash before that is rolled back
// at the next start and the dependents restarted; a crash during it (a
// dependent may be left as "<name>-bulwark-old") is reported for a human.
func (u *Updater) findDependents(ctx context.Context, parent *docker.ContainerInspect) ([]*netDependent, error) {
	fail := func(format string, args ...any) ([]*netDependent, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrDependentsUnverifiable}, args...)...)
	}
	all, err := u.Docker.ListContainers(ctx, true)
	if err != nil {
		return fail("list containers: %w", err)
	}
	// bulwark itself shares (or is) this container's network namespace: the
	// update would cut its own connection to the engine.
	if owner := u.netnsOwnerID(); owner != "" && owner == parent.ID {
		return nil, fmt.Errorf("%w: %w; update it by hand", ErrDependentsUnverifiable, ErrOwnNetnsParent)
	}
	parentName := parent.NameWithoutSlash()
	names := make(map[string]bool, len(all))
	for _, c := range all {
		names[c.Name] = true
	}
	var deps []*netDependent
	var others []docker.Container
	for _, c := range all {
		if c.ID == parent.ID {
			continue
		}
		if joinsNetworkOf(c.NetworkMode, parent.ID, parentName) {
			if strings.HasSuffix(c.Name, "-bulwark-old") {
				return fail("%s is a leftover of an interrupted update", c.Name)
			}
			// A leftover of an earlier attempt would 409 the rename mid-update.
			if names[c.Name+"-bulwark-old"] {
				return fail("%s-bulwark-old exists (leftover of an interrupted update)", c.Name)
			}
			dep, err := u.prepareDependent(ctx, c)
			if err != nil {
				return fail("%s: %w", c.Name, err)
			}
			deps = append(deps, dep)
		} else {
			others = append(others, c)
		}
	}
	// A dependent of a dependent would lose its network namespace when the
	// middle container is recreated, and is not re-attached: refuse.
	for _, d := range deps {
		for _, c := range others {
			if joinsNetworkOf(c.NetworkMode, d.oldID, d.name) {
				return fail("%s shares the network of dependent %s (nested shared networks are not supported)", c.Name, d.name)
			}
		}
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].name < deps[j].name })
	return deps, nil
}

// prepareDependent inspects one dependent and builds its create config for
// the image it already runs.
func (u *Updater) prepareDependent(ctx context.Context, c docker.Container) (*netDependent, error) {
	insp, err := u.Docker.InspectContainer(ctx, c.ID)
	if err != nil {
		return nil, fmt.Errorf("inspect: %w", err)
	}
	if insp == nil {
		return nil, errors.New("inspect: container not found")
	}
	ref := insp.ImageRef
	if ref == "" {
		return nil, errors.New("container has no image reference")
	}
	// A dependent created with --rm (HostConfig.AutoRemove) is deleted by the
	// engine the moment it is stopped, so it cannot be preserved for a
	// rollback: re-pointing it would destroy it. Hold instead.
	var hc struct {
		AutoRemove bool `json:"AutoRemove"`
	}
	if len(insp.HostConfig) > 0 {
		if err := json.Unmarshal(insp.HostConfig, &hc); err != nil {
			return nil, fmt.Errorf("decode HostConfig: %w", err)
		}
	}
	if hc.AutoRemove {
		return nil, errors.New("created with --rm (auto-remove): stopping it would delete it, so it cannot be preserved for a rollback; update the parent by hand")
	}
	// A dependent that cannot pass the health wait right now fails it twice,
	// recreated and restored, so the update would end rollback_failed with
	// the parent down for nothing. Hold instead; the hold clears on its own
	// once the dependent has been up and healthy for the stability window.
	if reason := u.notSettled(insp); reason != "" {
		return nil, errors.New(reason)
	}
	// Never move a dependent to a different image as a side effect: the
	// reference it was created from must still resolve to the image it runs.
	img, err := u.Docker.InspectImage(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("inspect image %s: %w", ref, err)
	}
	if img == nil || img.ID != insp.Image {
		return nil, fmt.Errorf("image %s no longer resolves to the image the container runs", ref)
	}
	cfg, err := u.buildCreateConfig(ctx, insp, ref)
	if err != nil {
		return nil, fmt.Errorf("build create config: %w", err)
	}
	if cfg, err = withNetworkMode(cfg, "container:placeholder"); err != nil {
		return nil, err
	}
	var cc struct {
		Labels map[string]string `json:"Labels"`
	}
	_ = json.Unmarshal(insp.Config, &cc)
	ht := docker.ParseLabels(docker.OperatorLabels(cc.Labels, img.Labels).Labels).HealthTimeout
	// Stored extended, so the re-point wait, the rollback restart and a
	// crash-recovery restart (from the journal) all cover its first probe.
	ht = u.coverFirstProbe(insp.NameWithoutSlash(), insp, ht, nil)
	return &netDependent{name: insp.NameWithoutSlash(), oldID: insp.ID, running: insp.Running, wasRunning: insp.Running, insp: insp, cfg: cfg, healthTimeout: ht, restartCount: insp.RestartCount, startedAt: insp.StartedAt}, nil
}

// checkDependentImage fails when the reference the dependent was created
// from no longer resolves to the image it runs: recreating it would silently
// move it onto another image.
func (u *Updater) checkDependentImage(ctx context.Context, d *netDependent) error {
	img, err := u.Docker.InspectImage(ctx, d.insp.ImageRef)
	if err != nil {
		return fmt.Errorf("inspect image %s: %w", d.insp.ImageRef, err)
	}
	if img == nil || img.ID != d.insp.Image {
		return fmt.Errorf("image %s changed during the update; the dependent would move onto a different image", d.insp.ImageRef)
	}
	return nil
}

// repointDependents recreates every dependent against newParentID. On
// success the old dependents are removed and the results returned. On
// failure every dependent is put back as it was (old container under its
// original name, stopped); cause is why, undoErr any step that could not be
// undone. The caller rolls the parent back and then calls
// restartDependents; late are containers found joined to the old parent that
// were never prepared. Their value is forcing this rollback before the old
// parent is removed; like every untouched dependent they are restarted only
// if they are running at that point. Undo and cleanup run on a fresh context: ctx may be
// the very thing that was cancelled.
func (u *Updater) repointDependents(ctx context.Context, parent *docker.ContainerInspect, deps []*netDependent, newParentID string, logger *slog.Logger) (results []DependentResult, late []*netDependent, cause, undoErr error) {
	for _, d := range deps {
		if err := u.repointOne(ctx, d, newParentID); err != nil {
			cause = fmt.Errorf("shared-network dependent %s: %w", d.name, err)
			logger.Warn("updater: dependent re-attach failed; undoing", "dependent", d.name, "err", err)
			return nil, nil, cause, u.undoDependents(deps)
		}
	}
	// Right before the old parent goes away, confirm nothing joined it while
	// the update ran (a container started on its network would be orphaned).
	late, err := u.recheckDependents(ctx, parent, deps)
	if err != nil {
		cause = fmt.Errorf("shared-network dependent: %w", err)
		logger.Warn("updater: dependent re-attach failed; undoing", "err", err)
		return nil, late, cause, u.undoDependents(deps)
	}
	rctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
	defer cancel()
	for _, d := range deps {
		rmErr := u.Docker.RemoveContainer(rctx, d.oldID, true)
		if rmErr != nil {
			logger.Warn("updater: failed to remove preserved old dependent", "dependent", d.name, "id", d.oldID, "err", rmErr)
		}
		results = append(results, DependentResult{Name: d.name, OldID: d.oldID, NewID: d.newID, Restarted: d.running, OldNotRemoved: rmErr != nil})
	}
	return results, nil, nil, nil
}

// joinersOf lists the containers other than parent that are joined to its
// network namespace right now.
func (u *Updater) joinersOf(ctx context.Context, parent *docker.ContainerInspect) ([]docker.Container, error) {
	all, err := u.Docker.ListContainers(ctx, true)
	if err != nil {
		return nil, err
	}
	parentName := parent.NameWithoutSlash()
	var out []docker.Container
	for _, c := range all {
		if c.ID != parent.ID && joinsNetworkOf(c.NetworkMode, parent.ID, parentName) {
			out = append(out, c)
		}
	}
	return out, nil
}

// strayJoinersOfNew reports containers joined to the NEW parent (by ID or by
// the name it now holds) that are not dependents bulwark handles, for example
// one that resolved container:<name> to it during the health wait. Removing
// the new parent in a rollback orphans them, so the rollback is failed and
// they are named; they are not touched. Call it before the rollback.
func (u *Updater) strayJoinersOfNew(newID, name string, deps []*netDependent) error {
	ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
	defer cancel()
	all, err := u.Docker.ListContainers(ctx, true)
	if err != nil {
		return fmt.Errorf("list joiners of the new parent before rolling back: %w", err)
	}
	var names []string
	for _, c := range all {
		if c.ID == newID || !joinsNetworkOf(c.NetworkMode, newID, name) {
			continue
		}
		if d := knownDependent(deps, c.ID); d != nil {
			continue
		}
		recreated := false
		for _, d := range deps {
			recreated = recreated || (d.newID != "" && d.newID == c.ID)
		}
		if !recreated {
			names = append(names, c.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("%s joined the new parent during the update and lose their network when it is removed; not repaired", strings.Join(names, ", "))
}

func knownDependent(deps []*netDependent, id string) *netDependent {
	for _, d := range deps {
		if d.oldID == id {
			return d
		}
	}
	return nil
}

// checkDependentSet is the re-check right before the parent is stopped:
// a container that joined it since the pre-flight (during a hook or the
// pull) was not prepared, and would lose its network. Nothing is touched yet,
// so the update is refused as ErrDependentsUnverifiable.
func (u *Updater) checkDependentSet(ctx context.Context, parent *docker.ContainerInspect, deps []*netDependent) error {
	joiners, err := u.joinersOf(ctx, parent)
	if err != nil {
		return fmt.Errorf("%w: re-list containers before stopping: %w", ErrDependentsUnverifiable, err)
	}
	for _, c := range joiners {
		if d := knownDependent(deps, c.ID); d != nil {
			// Started crash-looping during the hook or pull: a restart since
			// the pre-flight, or one in progress now.
			live, err := u.Docker.InspectContainer(ctx, d.oldID)
			if err != nil {
				return fmt.Errorf("%w: %s: re-inspect before stopping: %w", ErrDependentsUnverifiable, d.name, err)
			}
			if live == nil {
				return fmt.Errorf("%w: %s left the network of %s since the pre-flight", ErrDependentsUnverifiable, d.name, parent.NameWithoutSlash())
			}
			// A manual or tool-driven restart (autoheal, compose up) resets
			// RestartCount to 0, so a changed start time counts as a restart
			// too.
			// A dependent stopped then and stopped now is not started by the
			// update, whatever it did in between.
			stillStopped := !d.wasRunning && c.State != "running" && c.State != "restarting" && !live.Running && !live.Restarting
			if !stillStopped && (c.State == "restarting" || live.Restarting || live.RestartCount > d.restartCount ||
				!live.StartedAt.Equal(d.startedAt)) {
				return fmt.Errorf("%w: %s: dependent started or restarted since the pre-flight (crash loop?); %s", ErrDependentsUnverifiable, d.name, unsettledWayOut)
			}
			// Stopped on its own (a crash with restart policy "no") or by
			// hand during the hook or pull: the update would start it again.
			if d.wasRunning && !live.Running && !live.Restarting {
				return fmt.Errorf("%w: %s: dependent stopped since the pre-flight; the next cycle leaves it stopped", ErrDependentsUnverifiable, d.name)
			}
			if reason := u.notSettled(live); reason != "" {
				return fmt.Errorf("%w: %s: %s", ErrDependentsUnverifiable, d.name, reason)
			}
			// The checks above already hold a dependent that was stopped at
			// the pre-flight and runs now; kept as defence in depth, from the
			// live state notSettled vetted, not the list's.
			d.wasRunning = d.wasRunning || live.Running
		} else {
			return fmt.Errorf("%w: %s joined the network of %s since the pre-flight", ErrDependentsUnverifiable, c.Name, parent.NameWithoutSlash())
		}
	}
	// A dependent that left (removed, or recreated elsewhere) since the
	// pre-flight: the prepared set is stale, so hold with nothing touched.
	for _, d := range deps {
		found := false
		for _, c := range joiners {
			if c.ID == d.oldID {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: %s left the network of %s since the pre-flight", ErrDependentsUnverifiable, d.name, parent.NameWithoutSlash())
		}
	}
	return nil
}

// recheckDependents lists containers again, right before the old parent is
// removed: a container still joined to it that was not prepared as a
// dependent (returned, so the caller can restart it after the parent is back),
// or a dependent that is running again on the old network, fails the update.
func (u *Updater) recheckDependents(ctx context.Context, parent *docker.ContainerInspect, deps []*netDependent) (late []*netDependent, err error) {
	joiners, err := u.joinersOf(ctx, parent)
	if err != nil {
		return nil, fmt.Errorf("re-list containers before removing the old parent: %w", err)
	}
	var bad error
	for _, c := range joiners {
		d := knownDependent(deps, c.ID)
		if d == nil {
			late = append(late, &netDependent{name: c.Name, oldID: c.ID, running: c.State == "running", wasRunning: c.State == "running"})
			if bad == nil {
				bad = fmt.Errorf("%s joined the network of %s during the update", c.Name, parent.NameWithoutSlash())
			}
		} else if c.State == "running" && bad == nil {
			bad = fmt.Errorf("%s is running again on the old network during the update", d.name)
		}
	}
	return late, bad
}

func (u *Updater) repointOne(ctx context.Context, d *netDependent, newParentID string) error {
	// Live state, not the pre-flight's: the dependent may have been started
	// or stopped while the parent was pulled, and the image its reference
	// resolves to may have moved (the parent's pull can move a shared tag).
	live, err := u.Docker.InspectContainer(ctx, d.oldID)
	if err != nil {
		return fmt.Errorf("re-inspect: %w", err)
	}
	if live == nil {
		return errors.New("re-inspect: container is gone")
	}
	d.running = d.wasRunning || live.Running
	if err := u.checkDependentImage(ctx, d); err != nil {
		return err
	}
	d.touched = true
	if err := u.Docker.StopContainer(ctx, d.oldID, u.StopTimeoutSec); err != nil {
		return fmt.Errorf("stop: %w", err)
	}
	preserved := d.name + "-bulwark-old"
	// Marked before the call: a rename whose ack was lost still happened.
	d.preserved = preserved
	if err := u.Docker.RenameContainer(ctx, d.oldID, preserved); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	cfg, err := withNetworkMode(d.cfg, "container:"+newParentID)
	if err != nil {
		return err
	}
	// Immediately before the create: the image must still be the one it runs.
	if err := u.checkDependentImage(ctx, d); err != nil {
		return err
	}
	d.createTried = true
	newID, err := u.Docker.CreateContainer(ctx, d.name, cfg)
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	d.newID = newID
	if !d.running {
		return nil
	}
	if err := u.Docker.StartContainer(ctx, newID); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	grace, _ := d.insp.HealthcheckStartPeriod()
	healthy, status, herr := u.waitForHealthyWithTimeout(ctx, newID, grace, d.healthTimeout)
	if !healthy {
		if herr != nil {
			return fmt.Errorf("health: %w", herr)
		}
		return fmt.Errorf("health check failed: status=%s", status)
	}
	insp, err := u.Docker.InspectContainer(ctx, newID)
	if err != nil {
		return fmt.Errorf("confirm running: %w", err)
	}
	if insp == nil || !insp.Running {
		return errors.New("not running after start")
	}
	return nil
}

// undoDependents removes each re-created dependent and renames the old one
// back, on a fresh context. A dependent whose undo fails is marked so it is
// never restarted from a half-undone state. A create whose ack was lost may
// have made a container under the original name: it is looked up by name
// and removed, so the old one can take the name back.
func (u *Updater) undoDependents(deps []*netDependent) error {
	ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
	defer cancel()
	var errs []error
	for i := len(deps) - 1; i >= 0; i-- {
		d := deps[i]
		if d.newID == "" && d.createTried {
			stray, err := u.Docker.InspectContainer(ctx, d.name)
			if err != nil {
				d.undoBad = true
				errs = append(errs, fmt.Errorf("dependent %s: check for a created container: %w", d.name, err))
				continue
			}
			if stray != nil && stray.ID != d.oldID {
				if isOurLostCreate(stray, d.name, d.cfg) {
					d.newID = stray.ID
				} else if stray.Name == "/"+d.name {
					// Holds the name but is not what the create made: leave it.
					d.undoBad = true
					errs = append(errs, fmt.Errorf("dependent %s: the container holding its name (%s) is not the one the create made; left alone", d.name, stray.ID))
					continue
				}
			}
		}
		if d.newID != "" {
			if err := u.Docker.RemoveContainer(ctx, d.newID, true); err != nil {
				d.undoBad = true
				errs = append(errs, fmt.Errorf("dependent %s: remove new container: %w", d.name, err))
				continue
			}
			d.newID = ""
		}
		if d.preserved != "" {
			if err := u.ensureName(ctx, d.oldID, d.name); err != nil {
				d.undoBad = true
				errs = append(errs, fmt.Errorf("dependent %s: rename old back: %w", d.name, err))
				continue
			}
			d.preserved = ""
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return rollbackErrors(errs)
}

// restartDependents restarts the dependents that are running, after the
// original parent is back: their network namespace died with its stop, so
// they only rejoin through a stop and start. A dependent bulwark stopped is
// restarted if it was running before; one it never touched is inspected live
// and restarted iff it is running now (it may have been started or stopped
// since the pre-flight; a container in a dead netns still reports Running).
// Any dependent that could not be confirmed is an error. A touched
// dependent's name needs no check here: undoDependents already restored it
// (the rename is recorded before it is attempted) or marked it undoBad.
func (u *Updater) restartDependents(deps []*netDependent, logger *slog.Logger) error {
	var errs []error
	for _, d := range deps {
		if d.undoBad {
			errs = append(errs, fmt.Errorf("dependent %s: not restarted: its undo failed", d.name))
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), u.dependentRestartBudget(d))
		err := u.restartDependent(ctx, d)
		cancel()
		if err != nil {
			logger.Error("updater: shared-network dependent could not be restored", "dependent", d.name, "err", err)
			errs = append(errs, fmt.Errorf("dependent %s: %w", d.name, err))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return rollbackErrors(errs)
}

// dependentRestartBudget bounds one restartDependent: the stop with its
// settle window, the start and its confirmation, and the health wait
// (which includes the stability window for a container with no
// HEALTHCHECK).
func (u *Updater) dependentRestartBudget(d *netDependent) time.Duration {
	var grace time.Duration
	if d.insp != nil {
		grace, _ = d.insp.HealthcheckStartPeriod()
	}
	return u.stopSettleWindow(d.insp) + 2*u.recoveryTimeout() + u.healthBudget(grace, d.healthTimeout)
}

func (u *Updater) restartDependent(ctx context.Context, d *netDependent) error {
	if !d.touched {
		live, err := u.Docker.InspectContainer(ctx, d.oldID)
		if err != nil {
			return fmt.Errorf("inspect: %w", err)
		}
		if live == nil {
			return errors.New("inspect: container is gone")
		}
		d.running = d.wasRunning || live.Running
	}
	if !d.running {
		return nil
	}
	if err := u.Docker.StopContainer(ctx, d.oldID, u.StopTimeoutSec); err != nil {
		return fmt.Errorf("stop: %w", err)
	}
	if err := u.startAndConfirm(ctx, d.oldID); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	var grace time.Duration
	if d.insp != nil {
		grace, _ = d.insp.HealthcheckStartPeriod()
	}
	healthy, status, herr := u.waitForHealthyWithTimeout(ctx, d.oldID, grace, d.healthTimeout)
	if herr != nil {
		return fmt.Errorf("restart: health: %w", herr)
	}
	if !healthy {
		return fmt.Errorf("restart: not healthy: status=%s", status)
	}
	return nil
}

// settleDependents runs after the parent was stopped (or a stop attempted)
// and the update did not end Applied: it restarts the running dependents and
// downgrades the outcome when any could not be restored, so a result never
// reads as a clean rollback with a dependent down. This includes a failed
// stop: the stop may have reached the daemon, and recoverBeforeCreate then
// starts the parent again under the same ID but in a NEW network namespace,
// so "parent running with its original ID" does not prove the dependents
// still have a network. Restarting them is a short blip; skipping it could
// leave them without one.
func (u *Updater) settleDependents(res *Result, deps []*netDependent, logger *slog.Logger) {
	if len(deps) == 0 || res.Outcome == OutcomeApplied {
		return
	}
	err := u.restartDependents(deps, logger)
	if err == nil {
		return
	}
	res.RolledBack = false
	if errors.Is(res.Err, ErrRollbackFailed) {
		res.Err = fmt.Errorf("%w; %w", res.Err, err)
		return
	}
	res.Outcome = OutcomeRollbackFailed
	res.Err = fmt.Errorf("%w; %w: %w", res.Err, ErrRollbackFailed, err)
}

// dependentWarnings lists operator-facing warnings for an applied update.
func dependentWarnings(results []DependentResult) []string {
	var w []string
	for _, r := range results {
		if r.OldNotRemoved {
			w = append(w, fmt.Sprintf("remove %s-bulwark-old by hand; until then updates of its parent are held", r.Name))
		}
	}
	return w
}

// joinRollbackErrs combines rollback errors, dropping nils.
func joinRollbackErrs(errs ...error) error {
	var out rollbackErrors
	for _, e := range errs {
		if e != nil {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// isCtxErr reports whether err is a cancelled or expired context.
func isCtxErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// rollbackWithStrays is rollbackPreserved preceded, once the new parent exists,
// by the check for containers that joined it; the rollback always runs, and
// any such joiner makes the outcome rollback_failed.
func (u *Updater) rollbackWithStrays(parent *docker.ContainerInspect, deps []*netDependent, originalName, preservedName, newID string, newRan bool, snapshotID string, snapshotDestroyed *bool, restoreGuard func(context.Context) error, hctx hooks.Context, rollbackHook string, hookRunner hooks.Runner, policy docker.RestartPolicy, healthTimeout time.Duration, logger *slog.Logger) error {
	var strayErr error
	if newID != "" {
		strayErr = u.strayJoinersOfNew(newID, originalName, deps)
	}
	return joinRollbackErrs(strayErr, u.rollbackPreserved(parent.ID, originalName, preservedName, newID, newRan, snapshotID, snapshotDestroyed, restoreGuard, hctx, rollbackHook, hookRunner, policy, healthTimeout, logger))
}

// unsettledWayOut ends every not-settled hold: the hold clears on its own
// once the dependent is stable, except when the parent's current version is
// what breaks it, which only a manual update of the parent can fix.
const unsettledWayOut = "held until it is stable; if the parent breaks it, update the parent by hand, else fix or stop the dependent"

// notSettled returns why a running dependent cannot pass the health wait's
// checks right now, or "" when it can. The health wait fails a dependent
// that restarts, or that is not healthy by its timeout, on the recreate and
// again on the restore. Between restarts the engine reports a crash-looping
// container as running with Restarting false, and a manual or tool-driven
// restart resets RestartCount to 0, so the start time is what counts: a
// dependent started within the stability window has not proved it stays up.
// A HEALTHCHECK dependent must also be healthy now. A stopped dependent is
// not started by the update, so it is never held here.
func (u *Updater) notSettled(c *docker.ContainerInspect) string {
	if c.Restarting {
		return "dependent is restarting (restart policy crash loop); " + unsettledWayOut
	}
	if !c.Running {
		return ""
	}
	if c.StartedAt.IsZero() {
		// Fail closed: without a start time there is no telling how long
		// it has been up.
		return "dependent is running but its start time is unknown; update the parent by hand"
	}
	if u.now().Sub(c.StartedAt) < u.stabilityWindow() && !u.verifiedSince(c) {
		return fmt.Sprintf("dependent started less than %s ago (restarts %d; crash loop?); %s", u.stabilityWindow(), c.RestartCount, unsettledWayOut)
	}
	if c.Health != docker.HealthNone && c.Health != docker.HealthHealthy {
		return fmt.Sprintf("dependent's health check is %s; %s, or fix its health check", c.Health, unsettledWayOut)
	}
	return ""
}

// verified records containers bulwark started and saw pass the health wait,
// with the engine's StartedAt at the passing poll: a shared-network dependent
// updated earlier in the same cycle has already proved it stays up, so its
// parent's update need not wait out a stability window for it (see
// notSettled). Comparing only engine timestamps keeps bulwark's clock out of
// it. Process-wide and keyed by the engine's unique container ID, because
// callers shallow-copy the Updater. A dependent's own health timeout may have
// clamped the window the health wait used; the re-point waits with the same
// timeout, and a later crash still shows as a restart or a new StartedAt.
var verified = struct {
	sync.Mutex
	started map[string]time.Time
}{started: map[string]time.Time{}}

// markVerified records that bulwark started id and saw it pass the health
// wait while the engine reported startedAt.
func (u *Updater) markVerified(id string, startedAt time.Time) {
	if id == "" || startedAt.IsZero() {
		return
	}
	verified.Lock()
	defer verified.Unlock()
	if len(verified.started) >= 256 { // only the current cycle matters
		clear(verified.started)
	}
	verified.started[id] = startedAt
}

// verifiedSince reports whether c is a container bulwark started and
// verified, not restarted since: no restart-policy restart and the very start
// it was verified in.
func (u *Updater) verifiedSince(c *docker.ContainerInspect) bool {
	verified.Lock()
	at, ok := verified.started[c.ID]
	verified.Unlock()
	return ok && c.RestartCount == 0 && c.StartedAt.Equal(at)
}

// resetVerified forgets every verified container. Tests only.
func resetVerified() {
	verified.Lock()
	clear(verified.started)
	verified.Unlock()
}
