package updater

import (
	"context"
	"errors"
	"fmt"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/snapshot/detect"
	"github.com/maethrillian-mysterium/bulwark/pkg/types"
)

// containerLister is the optional read capability auto-inference needs to
// see which other running containers bind into the same dataset. The real
// *docker.Client provides it; a DockerClient without it makes
// auto-inference refuse (fail closed).
type containerLister interface {
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
}

// InferSnapshotTarget resolves the snapshot target for a container that
// opted into bulwark.snapshot.auto (see inferSnapshotTarget for every
// refusal). The apply pipeline calls it before deciding to apply, turns a
// refusal into a hold, and passes the result back as
// ApplyOptions.SnapshotTarget with SnapshotInferred set, so the updater
// re-runs the same check right before the snapshot.
func (u *Updater) InferSnapshotTarget(ctx context.Context, containerID string) (string, error) {
	if u.Docker == nil {
		return "", errors.New("no docker client to inspect the container")
	}
	insp, err := u.Docker.InspectContainer(ctx, containerID)
	if err != nil {
		return "", fmt.Errorf("inspect: %w", err)
	}
	if insp == nil {
		return "", errors.New("inspect: container not found")
	}
	return u.inferSnapshotTarget(ctx, insp)
}

// inferSnapshotTarget resolves the snapshot target for a container that
// opted into bulwark.snapshot.auto. It refuses (returns an error) when:
// no mount table is wired, the container has no bind on a
// snapshot-capable filesystem, the other running containers cannot be
// listed or inspected, or another running container binds into the same
// dataset or subvolume (a restore would revert that container's data
// while it runs). Every refusal aborts the update before any mutation;
// the caller never silently proceeds without the snapshot it was asked
// to take.
func (u *Updater) inferSnapshotTarget(ctx context.Context, insp *docker.ContainerInspect) (string, error) {
	if u.MountTable == nil {
		return "", errors.New("no host mount table available")
	}
	if u.Snapshots == nil {
		return "", errors.New("no snapshot backend is active")
	}
	// Auto-infer maps binds to ZFS datasets or Btrfs subvolumes; any
	// other backend (restic, proxmox) would be handed a target it cannot
	// use, so it is refused rather than guessed.
	fsType := u.Snapshots.Name()
	if fsType != "zfs" && fsType != "btrfs" {
		return "", fmt.Errorf("the %s backend does not support auto-inferred targets; set an explicit target", fsType)
	}
	// Reload so a dataset created since startup is seen.
	tbl, err := u.MountTable.Fresh(ctx)
	if err != nil {
		return "", fmt.Errorf("reload host mount table: %w", err)
	}
	self, err := detect.ParseHostConfigBinds(insp.HostConfig)
	if err != nil {
		return "", fmt.Errorf("parse binds: %w", err)
	}
	lister, ok := u.Docker.(containerLister)
	if !ok {
		return "", errors.New("docker client cannot list containers to check for a shared dataset")
	}
	running, err := lister.ListContainers(ctx, false)
	if err != nil {
		return "", fmt.Errorf("list running containers: %w", err)
	}
	others := make(map[string][]detect.BindMount, len(running))
	for _, c := range running {
		if c.ID == insp.ID {
			continue
		}
		ci, err := u.Docker.InspectContainer(ctx, c.ID)
		if err != nil {
			return "", fmt.Errorf("inspect %s: %w", c.Name, err)
		}
		if ci == nil {
			return "", fmt.Errorf("inspect %s: no result", c.Name)
		}
		binds, err := detect.ParseHostConfigBinds(ci.HostConfig)
		if err != nil {
			return "", fmt.Errorf("parse binds of %s: %w", c.Name, err)
		}
		others[c.Name] = binds
	}
	target, err := detect.ResolveTarget(self, others, tbl, fsType)
	if err != nil {
		return "", err
	}
	// The target reaches zfs/btrfs as an argument, so it gets the same
	// check as an operator-set dataset (no argument injection).
	if err := types.ValidateSnapshotTarget(target); err != nil {
		return "", fmt.Errorf("inferred an unusable target: %w", err)
	}
	return target, nil
}

// recheckInferredTarget runs the inference again for an apply whose
// target was auto-inferred and refuses unless it still resolves to the
// same target: a container started since may now share the dataset, or
// the mount table may have changed under it.
func (u *Updater) recheckInferredTarget(ctx context.Context, insp *docker.ContainerInspect, want string) error {
	again, err := u.inferSnapshotTarget(ctx, insp)
	if err == nil && again != want {
		err = fmt.Errorf("target changed from %s to %s", want, again)
	}
	if err != nil {
		return fmt.Errorf("snapshot auto-infer: %w", err)
	}
	return nil
}
