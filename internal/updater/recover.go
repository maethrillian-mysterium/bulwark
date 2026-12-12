package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/ranklancer/bulwark/internal/docker"
	"github.com/ranklancer/bulwark/internal/hooks"
)

// ContainerLister lists containers, stopped ones included when all is
// true. *docker.Client satisfies it.
type ContainerLister interface {
	ListContainers(ctx context.Context, all bool) ([]docker.Container, error)
}

// RecoveryAction is what startup recovery did about one interrupted update.
type RecoveryAction string

const (
	// RecoveryCompleted: the new container had passed its health check;
	// recovery removed the old container and the snapshot.
	RecoveryCompleted RecoveryAction = "completed"
	// RecoveryRolledBack: the old container is back under its own name and
	// confirmed running, on restored data when a snapshot was involved.
	RecoveryRolledBack RecoveryAction = "rolled_back"
	// RecoveryFailed: recovery tried and a step failed; see Err.
	RecoveryFailed RecoveryAction = "failed"
	// RecoveryNeedsHuman: recovery could not prove any action safe and
	// changed nothing except, for a stopped old container, its restart
	// policy (to "no", so a reboot cannot start it on the wrong data).
	RecoveryNeedsHuman RecoveryAction = "needs_human"
)

// Recovery reports what startup recovery found and did for one container.
type Recovery struct {
	Container  string // original name
	OldID      string
	NewID      string
	OldImage   string
	NewImage   string
	SnapshotID string
	Action     RecoveryAction
	// Err explains a failure, or why a human is needed. nil only for
	// RecoveryCompleted and RecoveryRolledBack; Note may still be set.
	Err error
	// Note is extra advice for a successful recovery (for example a
	// restart policy that could not be known).
	Note string
}

// Recover finishes or undoes updates that a crash, restart or OOM kill
// interrupted. Call it once at startup, before the first scan. It holds the
// apply lock, so it never touches an update another process is running.
//
// Journaled updates (u.Journal) are resolved by the phase they reached:
//
//   - stopping: the old container may be stopped or renamed; it is renamed
//     back, its restart policy put back, and started. Nothing ran on the
//     data, so the snapshot is destroyed.
//   - recreating: a new container may exist but never started; it is
//     removed, the snapshot destroyed, the old container restored.
//   - started: the new container may have written to the data; it is
//     removed, the snapshot restored, the old container restored, exactly
//     as a failed health check would have done.
//   - healthy: the new container passed health; if it is still running the
//     update is completed (old container and snapshot removed), otherwise
//     it is rolled back as for "started".
//
// A container named "<name>-bulwark-old" with no journal entry (a crash
// with no journal, an older bulwark, or a rollback already reported as
// failed) is restored only when that is provably no worse than the rollback
// would have been: it is stopped, nothing holds its original name, and no
// snapshot backend is configured (so there is no data restore to miss).
// Anything else is reported for a human; a stopped leftover gets restart
// policy "no" so a reboot cannot start it beside its replacement.
func (u *Updater) Recover(ctx context.Context, lister ContainerLister) ([]Recovery, error) {
	logger := u.Logger
	if logger == nil {
		logger = slog.Default()
	}
	unlock, err := u.lockApply(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	var entries []JournalEntry
	if u.Journal != nil {
		if entries, err = u.Journal.List(); err != nil {
			return nil, fmt.Errorf("recovery: %w", err)
		}
	}
	all, err := lister.ListContainers(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("recovery: list containers: %w", err)
	}
	byID := make(map[string]docker.Container, len(all))
	byName := make(map[string]docker.Container, len(all))
	for _, c := range all {
		byID[c.ID] = c
		byName[c.Name] = c
	}

	var out []Recovery
	handled := make(map[string]bool, len(entries))
	for _, e := range entries {
		handled[e.OldID] = true
		r := u.recoverEntry(e, byID, byName, logger)
		if err := u.Journal.Delete(e.OldID); err != nil {
			// Reported, not retried: the next start sees the same entry and
			// re-runs a recovery that is safe to repeat.
			r.Err = errors.Join(r.Err, fmt.Errorf("clear journal entry: %w", err))
			if r.Action != RecoveryNeedsHuman {
				r.Action = RecoveryFailed
			}
		}
		out = append(out, r)
	}
	for _, c := range all {
		if handled[c.ID] || !strings.HasSuffix(c.Name, PreservedSuffix) {
			continue
		}
		out = append(out, u.recoverLeftover(c, byName, logger))
	}
	for _, r := range out {
		logger.Warn("updater: startup recovery", "container", r.Container, "action", string(r.Action), "old_id", r.OldID, "new_id", r.NewID, "snapshot", r.SnapshotID, "err", r.Err)
	}
	return out, nil
}

// recoverEntry resolves one journaled update.
func (u *Updater) recoverEntry(e JournalEntry, byID, byName map[string]docker.Container, logger *slog.Logger) Recovery {
	r := Recovery{Container: e.Container, OldID: e.OldID, NewID: e.NewID, OldImage: e.OldImage, NewImage: e.NewImage, SnapshotID: e.SnapshotID}
	needsHuman := func(format string, args ...any) Recovery {
		r.Action = RecoveryNeedsHuman
		r.Err = fmt.Errorf(format, args...)
		return r
	}
	if e.Container == "" {
		return needsHuman("journal entry for %s has no container name", e.OldID)
	}
	if _, ok := byID[e.OldID]; !ok {
		if e.SnapshotID != "" {
			return needsHuman("bulwark stopped mid-update (phase %s) and the old container is gone; snapshot %q kept, check the service", e.Phase, e.SnapshotID)
		}
		return needsHuman("bulwark stopped mid-update (phase %s) and the old container is gone; check the service", e.Phase)
	}
	preserved := e.Container + PreservedSuffix
	hctx := hooks.Context{Container: e.Container, ContainerID: e.OldID, OldImage: e.OldImage, NewImage: e.NewImage, SnapshotID: e.SnapshotID}
	// holder is a container other than the old one that holds the original
	// name: the new one, or one somebody else created meanwhile.
	holder, nameTaken := byName[e.Container]
	nameTaken = nameTaken && holder.ID != e.OldID
	// foreign: the name is held by neither the old nor the recorded new
	// container. Renaming the old one back would clash, and starting it
	// under its preserved name could put two instances on the same data.
	foreign := nameTaken && (e.NewID == "" || holder.ID != e.NewID)

	rollback := func(newID string, newRan bool) Recovery {
		err := u.rollbackPreserved(e.OldID, e.Container, preserved, newID, newRan, e.SnapshotID, hctx, "", nil, e.RestartPolicy, logger)
		if err != nil {
			r.Action = RecoveryFailed
			r.Err = fmt.Errorf("%w: %w", ErrRollbackFailed, err)
			return r
		}
		r.Action = RecoveryRolledBack
		return r
	}

	switch e.Phase {
	case PhaseStopping:
		if foreign {
			return needsHuman("bulwark stopped mid-update while stopping %s, and container %s now holds its name", e.Container, holder.ID)
		}
		ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
		insp, err := u.Docker.InspectContainer(ctx, e.OldID)
		cancel()
		if err != nil || insp == nil {
			if err == nil {
				err = errors.New("not found")
			}
			r.Action = RecoveryFailed
			r.Err = fmt.Errorf("inspect old container: %w", err)
			return r
		}
		res := Result{SnapshotID: e.SnapshotID}
		u.recoverBeforeCreate(&res, insp, e.Container, errors.New("bulwark stopped mid-update"), false, e.RestartPolicy, logger)
		if res.Outcome != OutcomeStopFailedRestored {
			r.Action = RecoveryFailed
			r.Err = res.Err
			return r
		}
		r.Action = RecoveryRolledBack
		return r

	case PhaseRecreating:
		newID := e.NewID
		if foreign {
			return needsHuman("bulwark stopped mid-update while creating the new %s; container %s holds the name and bulwark has no record of creating it", e.Container, holder.ID)
		}
		if _, ok := byID[newID]; !ok {
			newID = "" // never created, or already gone
		}
		return rollback(newID, false)

	case PhaseHealthy:
		if n, ok := byID[e.NewID]; ok && e.NewID != "" && n.State == "running" {
			ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
			defer cancel()
			if err := u.Docker.RemoveContainer(ctx, e.OldID, true); err != nil {
				r.Action = RecoveryFailed
				r.Err = fmt.Errorf("the update had passed health, but the old container %s could not be removed: %w", preserved, err)
				return r
			}
			res := Result{SnapshotID: e.SnapshotID}
			u.tryDestroySnapshot(ctx, &res, logger)
			r.Action = RecoveryCompleted
			return r
		}
		fallthrough // the new container is not running any more: undo it

	case PhaseStarted:
		if foreign {
			return needsHuman("bulwark stopped mid-update after starting the new %s; container %s holds the name and is not the one bulwark created", e.Container, holder.ID)
		}
		newID := e.NewID
		if _, ok := byID[newID]; !ok {
			newID = "" // already gone
		}
		return rollback(newID, true)
	}
	return needsHuman("journal entry for %s has unknown phase %q", e.Container, e.Phase)
}

// recoverLeftover handles a "<name>-bulwark-old" container with no journal
// entry.
func (u *Updater) recoverLeftover(c docker.Container, byName map[string]docker.Container, logger *slog.Logger) Recovery {
	name := strings.TrimSuffix(c.Name, PreservedSuffix)
	r := Recovery{Container: name, OldID: c.ID, OldImage: c.Image}
	ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
	defer cancel()

	needsHuman := func(reason string) Recovery {
		r.Action = RecoveryNeedsHuman
		r.Err = errors.New(reason)
		if c.State == "running" {
			return r
		}
		insp, err := u.Docker.InspectContainer(ctx, c.ID)
		if err != nil || insp == nil {
			r.Err = fmt.Errorf("%s; could not read its restart policy, so a daemon restart may start it", reason)
			return r
		}
		if policy := insp.RestartPolicy(); !policy.IsNone() {
			if err := u.updateRestartPolicy(ctx, c.ID, docker.RestartPolicyNone); err != nil {
				r.Err = fmt.Errorf("%s; could not clear its restart policy %q, so a daemon restart may start it: %w", reason, policy.Name, err)
			} else {
				r.Err = fmt.Errorf("%s; its restart policy was %q and is now \"no\", so put it back when you start it", reason, policy.Name)
			}
		}
		return r
	}

	if name == "" {
		return needsHuman(fmt.Sprintf("container %s has no name before %s", c.Name, PreservedSuffix))
	}
	if c.State == "running" {
		return needsHuman(fmt.Sprintf("%s is running under its preserved name %s and bulwark has no record of its update", name, c.Name))
	}
	if holder, ok := byName[name]; ok {
		return needsHuman(fmt.Sprintf("%s is stopped under its preserved name %s; container %s holds the name %s, and bulwark has no record of which one should run", name, c.Name, holder.ID, name))
	}
	if u.Snapshots != nil {
		return needsHuman(fmt.Sprintf("%s is stopped under its preserved name %s with no record of its update; a data snapshot may need restoring before it runs again", name, c.Name))
	}

	// Same as the end of a rollback with no snapshot: rename back, start.
	if err := u.Docker.RenameContainer(ctx, c.ID, name); err != nil {
		r.Action = RecoveryFailed
		r.Err = fmt.Errorf("rename %s back to %s: %w", c.Name, name, err)
		return r
	}
	if err := u.startAndConfirm(ctx, c.ID); err != nil {
		r.Action = RecoveryFailed
		r.Err = err
		return r
	}
	r.Action = RecoveryRolledBack
	if insp, err := u.Docker.InspectContainer(ctx, c.ID); err == nil && insp != nil && insp.RestartPolicy().IsNone() {
		r.Note = "its restart policy is \"no\"; if that is not what it had before the update, set it again (docker update --restart)"
	}
	return r
}
