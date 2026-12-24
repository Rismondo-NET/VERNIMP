package processwork

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Scheduler owns one deadline wait for all cells. A lane limits concurrent
// callbacks of one kind. In particular slow schedules cannot block watchdogs,
// and a wave of simultaneous activations doesn't start N database scans. A
// group runs one callback of a lane at a time, however long it takes. For the
// other groups it counts for laneTime only, so slow cells cannot use up a lane
// and no more callbacks of a lane run than there are groups. A callback that
// panics, or that takes longer than PassLimit, ends alone: its group hears of
// it, and it runs again after a growing pause.
type Scheduler struct {
	clock   clock.Clock
	mu      sync.Mutex
	changed chan struct{}
	pending []*task
	running map[*task]bool
	limit   time.Duration // PassLimit, except in tests
}

func NewScheduler(clk clock.Clock) *Scheduler {
	return &Scheduler{clock: clk, changed: make(chan struct{}, 1), running: make(map[*task]bool), limit: PassLimit}
}

// laneTime is how long a callback keeps other groups from the lane.
const laneTime = 10 * time.Second

type Group struct {
	// Failed and Worked hear of a callback that panicked, and of the first one
	// that ended well after a start or after a panic. Set them before Add.
	Failed func(ctx context.Context, lane string, p *Panic)
	Worked func(ctx context.Context, lane string)

	s      *Scheduler
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (s *Scheduler) Group(parent context.Context) *Group {
	ctx, cancel := context.WithCancel(parent)
	return &Group{s: s, ctx: ctx, cancel: cancel}
}

type task struct {
	group *Group
	lane  string
	due   time.Time
	since time.Time // while it runs
	pass  func(context.Context) time.Duration

	failures int
	worked   bool
}

// Add schedules the first call after delay. The result is the delay from
// completion to the next call; zero retires the registration.
func (g *Group) Add(lane string, delay time.Duration, pass func(context.Context) time.Duration) {
	s := g.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if g.ctx.Err() == nil {
		s.pending = append(s.pending, &task{group: g, lane: lane, due: s.clock.Now().Add(delay), pass: pass})
		s.signal()
	}
}

func (g *Group) Every(lane string, delay, interval time.Duration, pass func(context.Context)) {
	g.Add(lane, delay, func(ctx context.Context) time.Duration { pass(ctx); return interval })
}

// Stop cancels only this group. Remove pending callbacks and exclude new
// starts before joining, including callbacks that ignore cancellation.
func (g *Group) Stop() {
	s := g.s
	g.cancel()
	s.mu.Lock()
	s.pending = slices.DeleteFunc(s.pending, func(t *task) bool { return t.group == g })
	s.mu.Unlock()
	s.signal()
	g.wg.Wait()
}

func (s *Scheduler) signal() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *Scheduler) run(t *task) {
	defer t.group.wg.Done()
	delay := t.attempt()
	due := s.clock.Now().Add(delay)
	s.mu.Lock()
	delete(s.running, t)
	if delay > 0 && t.group.ctx.Err() == nil {
		t.due = due
		s.pending = append(s.pending, t)
	}
	s.mu.Unlock()
	s.signal()
}

func (t *task) attempt() (delay time.Duration) {
	ctx, panicked := Watch(t.group.ctx)
	ctx, stop := Limit(ctx, t.group.s.limit)
	defer stop()
	func() {
		defer Contain(ctx, nil)
		delay = t.pass(ctx)
	}()
	p := panicked()
	if err := Overlong(ctx); err != nil && p == nil {
		p = &Panic{What: err.Error(), Late: true}
	}
	hear := t.group.Worked
	if p != nil {
		t.failures++
		t.worked = false
		delay = max(delay, Pause(t.failures))
		hear = func(ctx context.Context, lane string) {
			if t.group.Failed != nil {
				t.group.Failed(ctx, lane, p)
			}
		}
	} else if t.failures = 0; t.worked || t.group.ctx.Err() != nil {
		return delay
	}
	t.worked = p == nil
	if hear != nil {
		defer Contain(ctx, nil) // a report must not end the process either
		hear(t.group.ctx, t.lane)
	}
	return delay
}

// dispatch scans in registration/requeue order. Busy lanes wake the scheduler
// on completion, not on a zero-duration timer. No I/O under the mutex.
func (s *Scheduler) dispatch() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	var next time.Time
	s.pending = slices.DeleteFunc(s.pending, func(t *task) bool {
		if t.group.ctx.Err() != nil {
			return true
		}
		at := t.due
		if !at.After(now) {
			at = s.free(t, now)
		}
		if at.IsZero() {
			return false
		}
		if at.After(now) {
			if next.IsZero() || at.Before(next) {
				next = at
			}
			return false
		}
		t.since = now
		s.running[t] = true
		t.group.wg.Add(1)
		go s.run(t)
		return true
	})
	return next
}

// free returns when t can start: now, when the oldest callback of a full lane
// stops counting, or never before another callback ends. It requires s.mu.
func (s *Scheduler) free(t *task, now time.Time) time.Time {
	first, counted := now, 0
	for r := range s.running {
		if r.lane != t.lane {
			continue
		}
		if r.group == t.group {
			return time.Time{}
		}
		if until := r.since.Add(laneTime); until.After(now) {
			if counted++; counted == 1 || until.Before(first) {
				first = until
			}
		}
	}
	if counted < Capacity {
		return now
	}
	return first
}

// Run drives one process. Cancel groups and call Stop to join their work;
// cancellation of Run alone stops dispatch, not the owners of the callbacks.
func (s *Scheduler) Run(ctx context.Context) {
	var timer <-chan time.Time
	var armed time.Time
	for ctx.Err() == nil {
		next := s.dispatch()
		if !next.IsZero() && (timer == nil || next.Before(armed)) {
			armed = next
			timer = s.clock.After(next.Sub(s.clock.Now()))
			// A fake clock can advance between computing the delay and arming.
			if !next.After(s.clock.Now()) {
				timer = nil
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-timer:
			timer = nil
		case <-s.changed:
		}
	}
}
