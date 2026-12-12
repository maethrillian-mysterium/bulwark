package updater

import (
	"context"
	"fmt"
	"time"
)

// applySem is the process-wide apply lock. Every update and every startup
// recovery holds it, whichever Updater value runs it and whatever started
// it (the scheduler, POST /api/v1/scans, the CLI). Two updates of the same
// container at once race on the rename and the second one's failure path
// can restart the old container while the first is mid-recreate (U04 H8).
// A channel rather than a sync.Mutex so a waiter can give up when its
// context ends.
var applySem = make(chan struct{}, 1)

// LockFileName is the cross-process apply lock's file name inside the data
// directory. A `bulwark scan --apply` run next to the daemon (docker exec)
// with the same data directory waits for the daemon's update to finish.
const LockFileName = "apply.lock"

// lockPollInterval is how often a waiter retries the cross-process lock.
const lockPollInterval = 200 * time.Millisecond

// lockApply takes the process-wide lock, then the cross-process file lock
// when u.LockPath is set. It waits until both are held or ctx ends, so a
// caller that gives up does so before any side effect. The returned
// function releases both.
func (u *Updater) lockApply(ctx context.Context) (func(), error) {
	select {
	case applySem <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for the running update: %w", ctx.Err())
	}
	if u.LockPath == "" {
		return func() { <-applySem }, nil
	}
	for {
		release, held, err := tryFileLock(u.LockPath)
		if err != nil {
			<-applySem
			return nil, fmt.Errorf("apply lock %s: %w", u.LockPath, err)
		}
		if held {
			return func() { release(); <-applySem }, nil
		}
		t := time.NewTimer(lockPollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			<-applySem
			return nil, fmt.Errorf("waiting for another bulwark process's update (%s): %w", u.LockPath, ctx.Err())
		case <-t.C:
		}
	}
}
