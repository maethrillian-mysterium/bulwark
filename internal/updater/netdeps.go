package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/ranklancer/bulwark/internal/docker"
)

// ErrDependentsUnverifiable is wrapped into Result.Err (with
// Result.DependentsBlocked set) when the containers sharing the target's
// network namespace (network_mode: container:X / service:X) cannot all be
// found and prepared for re-attachment. Nothing was touched.
var ErrDependentsUnverifiable = errors.New("shared-network dependents cannot be verified")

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
}

// netDependent is a container that joins the target's network namespace.
// Its netns dies with the target, and the engine cannot restart it against a
// removed parent, so it must be recreated against the new parent's ID.
type netDependent struct {
	name    string
	oldID   string
	running bool
	insp    *docker.ContainerInspect
	cfg     docker.CreateContainerConfig

	preserved string // name the old container was renamed to, once done
	newID     string // new container, once created
	undoBad   bool   // undo failed: its old container must not be restarted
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
func (u *Updater) findDependents(ctx context.Context, parent *docker.ContainerInspect) ([]*netDependent, error) {
	fail := func(format string, args ...any) ([]*netDependent, error) {
		return nil, fmt.Errorf("%w: %s", ErrDependentsUnverifiable, fmt.Sprintf(format, args...))
	}
	all, err := u.Docker.ListContainers(ctx, true)
	if err != nil {
		return fail("list containers: %v", err)
	}
	parentName := parent.NameWithoutSlash()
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
			dep, err := u.prepareDependent(ctx, c)
			if err != nil {
				return fail("%s: %v", c.Name, err)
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
	return &netDependent{name: insp.NameWithoutSlash(), oldID: insp.ID, running: insp.Running, insp: insp, cfg: cfg}, nil
}

// repointDependents recreates every dependent against newParentID. On
// success the old dependents are removed and the results returned. On
// failure every dependent is put back as it was (old container under its
// original name, stopped); cause is why, undoErr any step that could not be
// undone. The caller rolls the parent back and then calls
// restartDependents.
func (u *Updater) repointDependents(ctx context.Context, deps []*netDependent, newParentID string, logger *slog.Logger) (results []DependentResult, cause, undoErr error) {
	for _, d := range deps {
		if err := u.repointOne(ctx, d, newParentID); err != nil {
			cause = fmt.Errorf("shared-network dependent %s: %w", d.name, err)
			logger.Warn("updater: dependent re-attach failed; undoing", "dependent", d.name, "err", err)
			return nil, cause, u.undoDependents(deps)
		}
	}
	for _, d := range deps {
		if err := u.Docker.RemoveContainer(ctx, d.oldID, true); err != nil {
			logger.Warn("updater: failed to remove preserved old dependent", "dependent", d.name, "id", d.oldID, "err", err)
		}
		results = append(results, DependentResult{Name: d.name, OldID: d.oldID, NewID: d.newID, Restarted: d.running})
	}
	return results, nil, nil
}

func (u *Updater) repointOne(ctx context.Context, d *netDependent, newParentID string) error {
	if err := u.Docker.StopContainer(ctx, d.oldID, u.StopTimeoutSec); err != nil {
		return fmt.Errorf("stop: %w", err)
	}
	preserved := d.name + "-bulwark-old"
	if err := u.Docker.RenameContainer(ctx, d.oldID, preserved); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	d.preserved = preserved
	cfg, err := withNetworkMode(d.cfg, "container:"+newParentID)
	if err != nil {
		return err
	}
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
	healthy, status, herr := u.waitForHealthyWithTimeout(ctx, newID, grace, 0)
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
// never restarted from a half-undone state.
func (u *Updater) undoDependents(deps []*netDependent) error {
	ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
	defer cancel()
	var errs []error
	for i := len(deps) - 1; i >= 0; i-- {
		d := deps[i]
		if d.newID != "" {
			if err := u.Docker.RemoveContainer(ctx, d.newID, true); err != nil {
				d.undoBad = true
				errs = append(errs, fmt.Errorf("dependent %s: remove new container: %w", d.name, err))
				continue
			}
			d.newID = ""
		}
		if d.preserved != "" {
			if err := u.Docker.RenameContainer(ctx, d.oldID, d.name); err != nil {
				d.undoBad = true
				errs = append(errs, fmt.Errorf("dependent %s: rename old back: %w (it remains as %s)", d.name, err, d.preserved))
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

// restartDependents restarts the dependents that were running, after the
// original parent is back: their network namespace died with its stop, so
// they only rejoin through a stop and start. Any dependent that could not be
// confirmed running is an error.
func (u *Updater) restartDependents(deps []*netDependent, logger *slog.Logger) error {
	var errs []error
	for _, d := range deps {
		if !d.running {
			continue
		}
		if d.undoBad {
			errs = append(errs, fmt.Errorf("dependent %s: not restarted: its undo failed", d.name))
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
		err := u.Docker.StopContainer(ctx, d.oldID, u.StopTimeoutSec)
		if err != nil {
			err = fmt.Errorf("stop: %w", err)
		} else if err = u.startAndConfirm(ctx, d.oldID); err != nil {
			err = fmt.Errorf("restart: %w", err)
		}
		cancel()
		if err != nil {
			logger.Error("updater: shared-network dependent could not be restarted", "dependent", d.name, "err", err)
			errs = append(errs, fmt.Errorf("dependent %s: %w", d.name, err))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return rollbackErrors(errs)
}

// settleDependents runs after the parent was stopped (or a stop attempted)
// and the update did not end Applied: it restarts the running dependents and
// downgrades the outcome when any could not be restored, so a result never
// reads as a clean rollback with a dependent down.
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
