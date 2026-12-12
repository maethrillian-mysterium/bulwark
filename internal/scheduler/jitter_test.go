package scheduler

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestRandomJitterBounds(t *testing.T) {
	if got := RandomJitter(0); got != 0 {
		t.Fatalf("RandomJitter(0) = %s", got)
	}
	if got := RandomJitter(-time.Second); got != 0 {
		t.Fatalf("RandomJitter(neg) = %s", got)
	}
	max := 50 * time.Millisecond
	for i := 0; i < 200; i++ {
		if d := RandomJitter(max); d < 0 || d > max {
			t.Fatalf("RandomJitter out of range: %s", d)
		}
	}
	if d := RandomJitter(time.Duration(1<<63 - 1)); d < 0 {
		t.Fatalf("RandomJitter(MaxInt64) negative: %s", d)
	}
}

func TestSchedulerJitterDelaysTickNotImmediate(t *testing.T) {
	ticks := make(chan time.Time)
	ran := make(chan struct{}, 4)
	var drawn int32
	s := &Scheduler{
		Interval:       time.Hour,
		RunImmediately: true,
		Jitter:         20 * time.Millisecond,
		JitterSource: func(max time.Duration) time.Duration {
			atomic.AddInt32(&drawn, 1)
			return 15 * time.Millisecond
		},
		newTicker: tickerReturning(ticks),
		Job:       func(context.Context) error { ran <- struct{}{}; return nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()

	<-ran // immediate run: no jitter drawn
	if n := atomic.LoadInt32(&drawn); n != 0 {
		t.Fatalf("jitter drawn for the immediate run: %d", n)
	}
	start := time.Now()
	ticks <- time.Now()
	<-ran
	if el := time.Since(start); el < 15*time.Millisecond {
		t.Fatalf("tick ran after %s, want >= 15ms of jitter", el)
	}
	if n := atomic.LoadInt32(&drawn); n != 1 {
		t.Fatalf("jitter draws = %d, want 1", n)
	}
	cancel()
	<-done
}

func TestSchedulerJitterClampsSourceOutput(t *testing.T) {
	s := &Scheduler{Jitter: 10 * time.Millisecond, JitterSource: func(time.Duration) time.Duration { return time.Hour }}
	start := time.Now()
	if !s.waitJitter(context.Background(), discardLogger(), "t") {
		t.Fatal("waitJitter returned false")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("out-of-range source output was not clamped to Jitter")
	}
	s.JitterSource = func(time.Duration) time.Duration { return -time.Hour }
	if !s.waitJitter(context.Background(), discardLogger(), "t") {
		t.Fatal("negative draw should run immediately")
	}
}

func TestSchedulerJitterIsCancellable(t *testing.T) {
	ticks := make(chan time.Time)
	var ran int32
	s := &Scheduler{
		Interval:     time.Hour,
		Jitter:       time.Hour,
		JitterSource: func(max time.Duration) time.Duration { return max },
		newTicker:    tickerReturning(ticks),
		Job:          func(context.Context) error { atomic.AddInt32(&ran, 1); return nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	ticks <- time.Now()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("want ctx error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel during jitter wait")
	}
	if atomic.LoadInt32(&ran) != 0 {
		t.Fatal("job ran after cancellation during jitter")
	}
}

func TestSchedulerNoJitterRunsImmediately(t *testing.T) {
	s := &Scheduler{}
	if !s.waitJitter(context.Background(), discardLogger(), "t") {
		t.Fatal("zero jitter must pass straight through")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.waitJitter(ctx, discardLogger(), "t") {
		t.Fatal("cancelled ctx must stop even with zero jitter")
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
