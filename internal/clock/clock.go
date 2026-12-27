// Package clock is the only place in the repository that may read the system
// clock or sleep. Every other package takes a Clock. The clock rule test
// (internal/archtest) enforces this.
package clock

import (
	"context"
	"sort"
	"sync"
	"time"
)

// StepTolerance excludes small synchronisation steps and clock resolution
// from evidence that a stored wait belongs to a different wall clock.
const StepTolerance = 5 * time.Minute

// Base changes only when the wall clock moves relative to elapsed time.
// UTC strips the real clock's monotonic reading before comparisons.
func Base(c Clock) time.Time { return c.Now().UTC().Add(-c.Elapsed()) }

// Clock is the single source of time.
type Clock interface {
	Now() time.Time
	// Elapsed grows with the time that passes. Unlike Now it does not jump when
	// the time of day is corrected, so it measures how long something takes.
	Elapsed() time.Duration
	// Sleep blocks for d or until ctx is done.
	Sleep(ctx context.Context, d time.Duration) error
	// After returns a channel that receives once after d.
	After(d time.Duration) <-chan time.Time
}

// Real is the system clock.
func Real() Clock { return realClock{} }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// begun carries the monotonic reading that time.Since compares with.
var begun = time.Now()

func (realClock) Elapsed() time.Duration { return time.Since(begun) }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// WithTimeout bounds a real I/O operation (a socket, a request) by wall-clock
// time. It is the one place context deadlines are created, because they read the
// system clock and cannot be driven by Fake. Scheduling decisions use Clock.
func WithTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, d)
}

// Fake is a clock that only moves when told to.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	elapsed time.Duration
	waiters []*waiter
}

type waiter struct {
	at time.Time
	ch chan time.Time
}

// NewFake returns a Fake starting at t.
func NewFake(t time.Time) *Fake { return &Fake{now: t} }

// Now implements Clock.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Elapsed implements Clock.
func (f *Fake) Elapsed() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.elapsed
}

// Advance moves the clock forward and wakes everything that became due.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.elapsed += d
	now := f.now
	var due []*waiter
	keep := f.waiters[:0]
	for _, w := range f.waiters {
		if !w.at.After(now) {
			due = append(due, w)
		} else {
			keep = append(keep, w)
		}
	}
	f.waiters = keep
	f.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
	for _, w := range due {
		w.ch <- now
	}
}

// StepBack moves the clock backwards by d, as a wall clock moves when its
// time is corrected. Waiters keep the instants they wait for.
func (f *Fake) StepBack(d time.Duration) {
	if d <= 0 {
		return
	}
	f.mu.Lock()
	f.now = f.now.Add(-d)
	f.mu.Unlock()
}

// StepAhead moves the clock forwards by d without letting time pass.
func (f *Fake) StepAhead(d time.Duration) {
	if d <= 0 {
		return
	}
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

// Set moves the clock to t (never backwards).
func (f *Fake) Set(t time.Time) {
	if d := t.Sub(f.Now()); d > 0 {
		f.Advance(d)
	}
}

// Sleep implements Clock.
func (f *Fake) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-f.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// After implements Clock.
func (f *Fake) After(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- f.now
		return ch
	}
	f.waiters = append(f.waiters, &waiter{at: f.now.Add(d), ch: ch})
	return ch
}

// Waiters reports how many sleepers are blocked (for tests).
func (f *Fake) Waiters() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waiters)
}
