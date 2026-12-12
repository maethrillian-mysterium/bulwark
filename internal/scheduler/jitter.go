package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"time"
)

// RandomJitter returns a uniformly random duration in [0, max] drawn from
// crypto/rand. A non-positive max yields 0. If the system source fails it
// returns 0: running on time is always safe, a failed jitter must never
// block a scan.
func RandomJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	n := binary.BigEndian.Uint64(b[:])
	span := uint64(max) + 1        // #nosec G115 -- max > 0, so no wrap (<= 2^63)
	return time.Duration(n % span) // #nosec G115 -- n%span <= max
}

// waitJitter sleeps for a random delay in [0, s.Jitter] before a scheduled
// firing. It returns false when ctx ended during the wait, in which case the
// caller must not run the job. A zero Jitter returns true immediately.
func (s *Scheduler) waitJitter(ctx context.Context, logger *slog.Logger, name string) bool {
	if s.Jitter <= 0 {
		return ctx.Err() == nil
	}
	pick := s.JitterSource
	if pick == nil {
		pick = RandomJitter
	}
	d := pick(s.Jitter)
	if d < 0 {
		d = 0
	}
	if d > s.Jitter {
		d = s.Jitter
	}
	logger.Info(name+": delaying scheduled run by jitter", "delay", d, "max", s.Jitter)
	if d == 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
