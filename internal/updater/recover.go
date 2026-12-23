package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/maethrillian-mysterium/bulwark/internal/docker"
	"github.com/maethrillian-mysterium/bulwark/internal/hooks"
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
	// Journaled is true when the update was on record (a crash part way);
	// false for a leftover found with no record.
	Journaled bool
	// snapDestroyed is true when recovery destroyed SnapshotID; a snapshot
	// still on disk after recovery pins the old image (see Recover).
	snapDestroyed bool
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
// with no journal, an older bulwark, a rollback already reported as failed,
// an update that passed health but whose old container could not be
// removed) is never started: nothing proves its data is the data it ran
// on. It is reported for a human every time, and a stopped one gets
// restart policy "no" so a reboot cannot start it beside its replacement.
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
	// settled holds the containers whose journaled update recovery resolved
	// and whose snapshot (if any) is destroyed or pinned. Per container it
	// holds the snapshot IDs recovery destroyed or pinned: a lease naming
	// any other snapshot is not settled and is left for the sweep.
	settled := map[string]map[string]bool{}
	for _, e := range entries {
		handled[e.OldID] = true
		oldImageID := u.recoveryOldImageID(ctx, e, byID)
		r := u.recoverEntry(e, byID, byName, logger)
		pinOK := true
		if u.ImageCleanup != nil && e.SnapshotID != "" && !r.snapDestroyed {
			// The snapshot stays on disk (restored and kept, a failed
			// recovery, or one left for a human): restoring it needs the
			// old image, so that image must never be removed.
			pinOK = u.pinSnapshotImage(e.Container, oldImageID, e.SnapshotID, "startup recovery", logger)
			if !pinOK {
				note := fmt.Sprintf("the image of kept snapshot %s could not be pinned, so image cleanup is blocked", e.SnapshotID)
				if u.ImageCleanupSweep {
					if r.Note != "" {
						note = r.Note + "; " + note
					}
					r.Note = note
				} else {
					// Cleanup is off: nothing is swept, so this is no
					// advice for the operator. The marker still stands.
					logger.Warn("updater: "+note, "container", e.Container)
				}
			}
		}
		if pinOK && e.Container != "" {
			if settled[e.Container] == nil {
				settled[e.Container] = map[string]bool{}
			}
			if e.SnapshotID != "" {
				settled[e.Container][e.SnapshotID] = true
			}
		}
		if err := u.Journal.Delete(e.OldID); err != nil {
			// Reported, not retried: the next start sees the same entry and
			// re-runs a recovery that is safe to repeat.
			// The action stands: what was done to the containers is still
			// true. The stale entry is only a note for the operator.
			note := fmt.Sprintf("its journal entry could not be cleared (%s), so the next start will look at it again", err)
			if r.Note != "" {
				note = r.Note + "; " + note
			}
			r.Note = note
		}
		out = append(out, r)
	}
	for _, c := range all {
		if handled[c.ID] || !strings.HasSuffix(c.Name, PreservedSuffix) {
			continue
		}
		out = append(out, u.recoverLeftover(c, byName, logger))
	}
	u.settleOrphanLeases(settled, logger)
	for _, r := range out {
		logger.Warn("updater: startup recovery", "container", r.Container, "action", string(r.Action), "old_id", r.OldID, "new_id", r.NewID, "snapshot", r.SnapshotID, "err", r.Err)
	}
	return out, nil
}

// recoveryOldImageID is the image ID the old container ran: the journal's,
// else the old container's own, else "" (the caller then blocks the sweep).
func (u *Updater) recoveryOldImageID(ctx context.Context, e JournalEntry, byID map[string]docker.Container) string {
	if e.OldImageID != "" || u.ImageCleanup == nil || e.SnapshotID == "" {
		return e.OldImageID
	}
	if _, ok := byID[e.OldID]; !ok {
		return ""
	}
	ictx, cancel := context.WithTimeout(ctx, u.recoveryTimeout())
	defer cancel()
	insp, err := u.Docker.InspectContainer(ictx, e.OldID)
	if err != nil || insp == nil {
		return ""
	}
	return insp.Image
}

// settleOrphanLeases drops the image-cleanup leases of the containers
// recovery resolved. Recovery holds the apply lock, so those leases belong
// to the crashed update: a kept snapshot is already pinned, and a destroyed
// or absent one needs nothing. A lease is dropped only when it names no
// snapshot or one recovery destroyed or pinned (settled[container]); a lease
// naming any other snapshot may still need its image and is left for the
// sweep, which turns it into a pin. A failure also leaves the lease for the
// sweep.
func (u *Updater) settleOrphanLeases(settled map[string]map[string]bool, logger *slog.Logger) {
	if u.ImageCleanup == nil || len(settled) == 0 {
		return
	}
	recs, err := u.ImageCleanup.List()
	if err != nil {
		logger.Warn("updater: recovery could not read the image-cleanup leases; the sweep will pin them", "err", err)
		return
	}
	var drop []SupersededImage
	for _, r := range recs {
		snaps, ok := settled[r.Container]
		if r.Lease && ok && (r.SnapshotID == "" || snaps[r.SnapshotID]) {
			drop = append(drop, r)
		}
	}
	if len(drop) == 0 {
		return
	}
	if err := u.ImageCleanup.Drop(drop); err != nil {
		logger.Warn("updater: recovery could not drop orphaned image-cleanup leases; the sweep will pin them", "err", err)
	}
}

// recoverEntry resolves one journaled update.
func (u *Updater) recoverEntry(e JournalEntry, byID, byName map[string]docker.Container, logger *slog.Logger) Recovery {
	r := Recovery{Container: e.Container, OldID: e.OldID, NewID: e.NewID, OldImage: e.OldImage, NewImage: e.NewImage, SnapshotID: e.SnapshotID, Journaled: true}
	// needsHuman leaves everything as found. The journal entry is deleted
	// afterwards, so the report carries what only it knew: the original
	// restart policy (the old container may now have "no").
	needsHuman := func(format string, args ...any) Recovery {
		r.Action = RecoveryNeedsHuman
		r.Err = fmt.Errorf(format, args...)
		if !e.RestartPolicy.IsNone() {
			r.Err = fmt.Errorf("%w; the old container's restart policy before the update was %q", r.Err, e.RestartPolicy.Name)
		}
		if len(e.Dependents) > 0 {
			r.Err = fmt.Errorf("%w; %s", r.Err, dependentsAdvice(e.Dependents))
		}
		return r
	}
	if e.Container == "" {
		return needsHuman("journal entry for %s has no container name", e.OldID)
	}
	old, oldExists := byID[e.OldID]
	newC, newExists := byID[e.NewID]
	newExists = newExists && e.NewID != ""

	// healthy: the new container passed its health check before the crash.
	// Its own restart policy brings it back after a reboot, so its current
	// state does not undo the update; but one that is not running is not
	// proof the service is up, so the fallback (old container, snapshot) is
	// kept for a human rather than thrown away or rolled back onto.
	if e.Phase == PhaseHealthy && newExists {
		if newC.State != "running" {
			kept := "nothing was changed"
			if oldExists {
				kept = fmt.Sprintf("the old container %s was kept", e.Container+PreservedSuffix)
			}
			if e.SnapshotID != "" {
				kept += fmt.Sprintf(", and snapshot %s", e.SnapshotID)
			}
			return needsHuman("the new %s had passed its health check but is %s now; %s", e.Container, newC.State, kept)
		}
		if oldExists && old.State == "running" {
			// Somebody started the old container again; removing it would
			// kill a running service.
			return needsHuman("the new %s had passed its health check, but the old container %s is running again; nothing was changed", e.Container, old.Name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
		defer cancel()
		if oldExists {
			if err := u.Docker.RemoveContainer(ctx, e.OldID, true); err != nil {
				r.Action = RecoveryFailed
				r.Err = fmt.Errorf("the update had passed health, but the old container %s could not be removed: %w", e.Container+PreservedSuffix, err)
				return r
			}
		}
		if u.Snapshots != nil && e.SnapshotID != "" {
			if err := u.Snapshots.Destroy(ctx, e.SnapshotID); err != nil {
				r.Note = fmt.Sprintf("snapshot %s could not be destroyed (%s); remove it by hand", e.SnapshotID, err)
			} else {
				r.snapDestroyed = true
			}
		}
		r.Action = RecoveryCompleted
		return r
	}

	if !oldExists {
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

	if e.Phase != PhaseStopping && old.State == "running" {
		// The old container was stopped by the update, so something else
		// started it (a daemon restart, an operator). Restoring data or
		// removing the new container under it is not safe.
		return needsHuman("the old container %s is running again although the update had stopped it; nothing was changed", old.Name)
	}

	// The same guard an in-process rollback uses: an auto-inferred target
	// may be shared by a container started since the snapshot.
	var restoreGuard func(context.Context) error
	if e.SnapshotInferred && e.SnapshotTarget != "" {
		restoreGuard = func(ctx context.Context) error {
			insp, err := u.Docker.InspectContainer(ctx, e.OldID)
			if err != nil || insp == nil {
				return fmt.Errorf("snapshot auto-infer: cannot re-check %s for sharing: inspect old container: %v", e.SnapshotTarget, err)
			}
			return u.recheckInferredTarget(ctx, insp, e.SnapshotTarget)
		}
	}
	rollback := func(newID string, newRan bool) Recovery {
		err := u.rollbackPreserved(e.OldID, e.Container, preserved, newID, newRan, e.SnapshotID, &r.snapDestroyed, restoreGuard, hctx, "", nil, e.RestartPolicy, e.HealthTimeout, logger)
		if err != nil {
			r.Action = RecoveryFailed
			r.Err = fmt.Errorf("%w: %w", ErrRollbackFailed, err)
			if len(e.Dependents) > 0 {
				r.Err = fmt.Errorf("%w; %s", r.Err, dependentsAdvice(e.Dependents))
			}
			return r
		}
		return u.restartJournaledDependents(r, e, byID)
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
		// stopFailed: the daemon may still be inside the stop the crashed
		// process asked for; wait for it to settle before restarting, or
		// the restart is a no-op on a container about to be killed.
		res := Result{SnapshotID: e.SnapshotID}
		u.recoverBeforeCreate(&res, insp, e.Container, errors.New("bulwark stopped mid-update"), true, e.RestartPolicy, e.HealthTimeout, logger)
		r.snapDestroyed = res.SnapshotDestroyed
		if res.Outcome != OutcomeStopFailedRestored {
			r.Action = RecoveryFailed
			r.Err = res.Err
			if len(e.Dependents) > 0 {
				r.Err = fmt.Errorf("%w; %s", r.Err, dependentsAdvice(e.Dependents))
			}
			return r
		}
		return u.restartJournaledDependents(r, e, byID)

	case PhaseRecreating:
		if foreign {
			return needsHuman("bulwark stopped mid-update while creating the new %s; container %s holds the name and bulwark has no record of creating it", e.Container, holder.ID)
		}
		newID := e.NewID
		if !newExists {
			newID = "" // never created, or already gone
		} else if newC.State != "created" {
			// The journal says it was never started, yet it has run (a
			// restart policy, a hand start): treat it as having written.
			return rollback(newID, true)
		}
		return rollback(newID, false)

	case PhaseRepointing:
		return needsHuman("bulwark stopped while re-attaching the containers that share the network of the new %s, which had passed its health check; the old container %s was kept stopped", e.Container, preserved)

	case PhaseHealthy:
		// The new container passed health and is gone now. Its image may
		// have migrated the data and the snapshot may already be destroyed
		// (a kept entry after a failed old-container removal), so starting
		// the old image is never safe without a human.
		return needsHuman("the new %s had passed its health check and is gone now; the old container %s was kept stopped because the new image may have changed its data", e.Container, preserved)

	case PhaseStarted:
		if foreign {
			return needsHuman("bulwark stopped mid-update after starting the new %s; container %s holds the name and is not the one bulwark created", e.Container, holder.ID)
		}
		if newExists && newC.State == "running" && (e.SnapshotID == "" || u.Snapshots == nil) {
			// The new container is up under its own name, and there is no
			// snapshot to put the data back. It may even have passed health
			// (a failed "healthy" write leaves "started" behind); starting
			// the old image on data the new one may have migrated is not
			// safe, and the service is not down, so a human decides.
			return needsHuman("bulwark stopped mid-update after starting the new %s, which is running but whose health check was not confirmed; with no snapshot to restore, the old container %s was kept stopped rather than started on data the new image may have changed. If the new version works, remove %s; this is reported on every start until then", e.Container, preserved, preserved)
		}
		newID := e.NewID
		if !newExists {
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
	// Never started without a record: the leftover may be from an update
	// that passed health (its image may have migrated the data), from a
	// rollback already reported as failed, or from one a human is handling.
	return needsHuman(fmt.Sprintf("%s is stopped under its preserved name %s and bulwark has no record of its update, so it was left as found; if %s should run, rename it back and start it", name, c.Name, name))
}

// restartJournaledDependents restarts the shared-network dependents once a
// rollback has put the old container back under the ID they are attached
// to. A dependent keeps running when its parent stops, but with no network
// left, and a restarted parent gets a NEW namespace: so every dependent that
// was running before the update or is running now is stopped, started and
// health-checked again, as an in-process rollback does (restartDependent).
func (u *Updater) restartJournaledDependents(r Recovery, e JournalEntry, byID map[string]docker.Container) Recovery {
	r.Action = RecoveryRolledBack
	var failed []string
	for _, jd := range e.Dependents {
		if _, ok := byID[jd.ID]; !ok {
			if jd.WasRunning {
				failed = append(failed, jd.Name+" (gone)")
			}
			continue
		}
		d := &netDependent{name: jd.Name, oldID: jd.ID, wasRunning: jd.WasRunning, healthTimeout: jd.HealthTimeout}
		ictx, icancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
		insp, err := u.Docker.InspectContainer(ictx, jd.ID)
		icancel()
		if err != nil || insp == nil {
			failed = append(failed, fmt.Sprintf("%s (inspect: %v)", jd.Name, err))
			continue
		}
		d.insp = insp
		ctx, cancel := context.WithTimeout(context.Background(), u.dependentRestartBudget(d))
		err = u.restartDependent(ctx, d)
		cancel()
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", jd.Name, err))
		}
	}
	if len(failed) > 0 {
		r.Action = RecoveryFailed
		r.Err = fmt.Errorf("the old %s is back, but these containers sharing its network could not be restarted: %s", e.Container, strings.Join(failed, ", "))
	}
	return r
}

// dependentsAdvice tells the operator what the dependents need: they keep
// running with no network once their parent stops, and only a restart after
// the parent runs again reattaches them.
func dependentsAdvice(deps []JournalDependent) string {
	return fmt.Sprintf("the containers sharing its network (%s) have no network until they are restarted once it runs again", dependentNames(deps))
}

func dependentNames(deps []JournalDependent) string {
	names := make([]string, 0, len(deps))
	for _, d := range deps {
		names = append(names, d.Name)
	}
	return strings.Join(names, ", ")
}
