package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ranklancer/bulwark/internal/docker"
)

// PreservedSuffix is appended to the old container's name while its
// replacement is created and verified. A container with this suffix that
// outlives its update is a leftover; startup recovery (Recover) deals with
// it.
const PreservedSuffix = "-bulwark-old"

// journalPut records a phase change and returns the error, logged. The
// caller decides whether it is fatal: the write before the new container
// starts is (a stale "recreating" would make recovery destroy the snapshot
// instead of restoring it); the others only make recovery more careful.
func (u *Updater) journalPut(e JournalEntry, logger *slog.Logger) error {
	if u.Journal == nil {
		return nil
	}
	err := u.Journal.Put(e)
	if err != nil {
		logger.Warn("updater: could not update the journal", "container", e.Container, "phase", string(e.Phase), "err", err)
	}
	return err
}

// recreateBudget bounds the detached recreate section of an update: the
// stop (with its settle window), rename, create and start, the health wait
// as waitForHealthyWithTimeout will run it, and a recovery step on top.
// Rollback phases run on contexts of their own, so it does not need to
// cover them.
func (u *Updater) recreateBudget(old *docker.ContainerInspect, deps []*netDependent, graceOverride, timeoutOverride time.Duration) time.Duration {
	budget := u.stopSettleWindow(old) + 4*u.recoveryTimeout() + u.healthBudget(graceOverride, timeoutOverride)
	// Each shared-network dependent is stopped, renamed, recreated, started,
	// health-checked and removed in the same section.
	for _, d := range deps {
		var grace time.Duration
		if d.insp != nil {
			grace, _ = d.insp.HealthcheckStartPeriod()
		}
		budget += u.stopSettleWindow(d.insp) + 4*u.recoveryTimeout() + u.healthBudget(grace, d.healthTimeout)
	}
	return budget
}

// healthBudget is the longest one health wait can take: the effective
// timeout (at least the start period plus one interval) and one more poll.
func (u *Updater) healthBudget(graceOverride, timeoutOverride time.Duration) time.Duration {
	timeout := u.HealthTimeout
	if timeoutOverride > 0 {
		timeout = timeoutOverride
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	interval := u.HealthInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if minTimeout := graceOverride + interval; timeout < minTimeout {
		timeout = minTimeout
	}
	return timeout + interval
}

// setRestartPolicy changes a container's restart policy when it differs
// from the one wanted. from is the policy the container is known to have.
// A failed call is an error: the update must not go on with an old
// container a daemon restart would start beside its replacement. Only a
// client that cannot change policies at all (test doubles) is let through.
func (u *Updater) setRestartPolicy(ctx context.Context, id string, from, to docker.RestartPolicy) error {
	if from.IsNone() && to.IsNone() {
		return nil
	}
	if err := u.updateRestartPolicy(ctx, id, to); err != nil && !errors.Is(err, errNoRestartPolicyUpdate) {
		return err
	}
	return nil
}

// restoreRestartPolicy puts the old container's original policy back
// before it is started again. A container whose policy was "no" needs
// nothing. Unlike clearing, a failure here is an error: the service would
// come up but not survive the next reboot.
func (u *Updater) restoreRestartPolicy(ctx context.Context, id string, policy docker.RestartPolicy) error {
	if policy.IsNone() {
		return nil
	}
	if err := u.updateRestartPolicy(ctx, id, policy); err != nil {
		if errors.Is(err, errNoRestartPolicyUpdate) {
			return nil // it was never cleared either
		}
		return fmt.Errorf("restore restart policy %q: %w", policy.Name, err)
	}
	return nil
}

// keepStopped makes sure an old container that is deliberately left
// stopped (its data was not restored, or the new container may still be
// running) has restart policy "no", so a daemon or host restart does not
// start it on the wrong data. fail records an error when that cannot be
// guaranteed.
func (u *Updater) keepStopped(id string, policy docker.RestartPolicy, fail func(string, ...any), logger *slog.Logger) {
	if policy.IsNone() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), u.recoveryTimeout())
	defer cancel()
	if err := u.updateRestartPolicy(ctx, id, docker.RestartPolicyNone); err != nil {
		fail("could not clear restart policy %q of the stopped old container, so a daemon restart may start it: %w", policy.Name, err)
		return
	}
	logger.Warn("updater: old container left stopped with restart policy \"no\"; put its policy back when you start it", "id", id, "original_policy", policy.Name)
}

// errNoRestartPolicyUpdate is returned when the Docker client cannot
// change restart policies.
var errNoRestartPolicyUpdate = errors.New("docker client cannot update restart policies")

func (u *Updater) updateRestartPolicy(ctx context.Context, id string, p docker.RestartPolicy) error {
	rp, ok := u.Docker.(RestartPolicyUpdater)
	if !ok {
		return errNoRestartPolicyUpdate
	}
	return rp.UpdateRestartPolicy(ctx, id, p)
}
