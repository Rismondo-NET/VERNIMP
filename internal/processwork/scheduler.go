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
// and a wave of simultaneous activations doesn't start N database scans.
type Scheduler struct {
	clock   clock.Clock
	mu      sync.Mutex
	changed chan struct{}
	pending []*task
	running map[string]int
}

func NewScheduler(clk clock.Clock) *Scheduler {
	return &Scheduler{clock: clk, changed: make(chan struct{}, 1), running: make(map[string]int)}
}

type Group struct {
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
	pass  func(context.Context) time.Duration
}

// Add schedules the first call after delay. The result is the delay from
// completion to the next call; zero retires the registration.
func (g *Group) Add(lane string, delay time.Duration, pass func(context.Context) time.Duration) {
	s := g.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if g.ctx.Err() == nil {
		s.pending = append(s.pending, &task{g, lane, s.clock.Now().Add(delay), pass})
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
	delay := t.pass(t.group.ctx)
	due := s.clock.Now().Add(delay)
	s.mu.Lock()
	s.running[t.lane]--
	if delay > 0 && t.group.ctx.Err() == nil {
		t.due = due
		s.pending = append(s.pending, t)
	}
	s.mu.Unlock()
	s.signal()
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
		if s.running[t.lane] >= Capacity {
			return false
		}
		if t.due.After(now) {
			if next.IsZero() || t.due.Before(next) {
				next = t.due
			}
			return false
		}
		s.running[t.lane]++
		t.group.wg.Add(1)
		go s.run(t)
		return true
	})
	return next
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
