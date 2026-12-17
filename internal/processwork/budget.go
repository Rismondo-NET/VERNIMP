// Package processwork owns the daemon's shared admission and periodic work.
// Nothing here knows a tenant name, database, job kind or target type.
package processwork

import (
	"context"
	"errors"
	"slices"
	"sync"
)

const Capacity = 4

// A Budget belongs to one process. The zero value is ready for use.
type Budget struct {
	mu                     sync.Mutex
	cells, running, active int
	waiting                []*Share
	devices                map[string]chan struct{}
}

// Share is registered once per engine, before starting its scheduler.
type Share struct {
	budget  *Budget
	running int
	closed  bool
}

func (b *Budget) Register() *Share {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cells++
	return &Share{budget: b}
}

// Try never queues a job snapshot or dispatches between ticks. Up to capacity
// reserve one slot for every other registered cell, including idle cells. Above
// capacity give each cell one turn, FIFO among denied cells. This requires
// continued ticks and jobs that eventually return; running work isn't preempted.
func (s *Share) Try() bool {
	b := s.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.closed {
		return false
	}
	if b.cells <= Capacity {
		// Count cells with work, not jobs: the third cell still gets its
		// first slot even when two peers have already started three jobs.
		if b.running >= Capacity || (s.running > 0 && b.running-b.active >= Capacity-b.cells) {
			return false
		}
	} else {
		if s.running != 0 {
			return false
		}
		pos := slices.Index(b.waiting, s)
		if pos < 0 {
			pos = len(b.waiting)
			b.waiting = append(b.waiting, s)
		}
		if pos >= Capacity-b.running {
			return false
		}
		b.waiting = slices.Delete(b.waiting, pos, pos+1)
	}
	if s.running == 0 {
		b.active++
	}
	s.running++
	b.running++
	return true
}

// Withdraw drops an unclaimed turn if this tick has no runnable work.
func (s *Share) Withdraw() {
	b := s.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting = slices.DeleteFunc(b.waiting, func(w *Share) bool { return w == s })
}

func (s *Share) Release() {
	b := s.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	b.running--
	s.running--
	if s.running == 0 {
		b.active--
	}
}

// Close removes this cell after its scheduler and jobs have drained.
func (s *Share) Close() {
	b := s.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	b.cells--
	if b.cells <= Capacity {
		b.waiting = nil
	} else {
		b.waiting = slices.DeleteFunc(b.waiting, func(w *Share) bool { return w == s })
	}
}

// Bind a device reservation to the complete pass, including recovery and
// handler cleanup. A profile may not have a recorded identity until first
// contact. Never change its persistent queue key to acquire this second lock.
type passKey struct{}
type pass struct {
	budget   *Budget
	identity string
	released bool
}

func (s *Share) Begin(ctx context.Context) (context.Context, func()) {
	p := &pass{budget: s.budget}
	return context.WithValue(ctx, passKey{}, p), func() {
		b := p.budget
		b.mu.Lock()
		defer b.mu.Unlock()
		p.released = true
		if p.identity != "" {
			close(b.devices[p.identity])
			delete(b.devices, p.identity)
			p.identity = ""
		}
	}
}

// LockDevice serializes passes by the authenticated identity, including the
// first write. Non-job callers of the same target helper are read-only. Never
// wait while holding a transaction or an engine mutex. One pass, one device.
func LockDevice(ctx context.Context, identity string) error {
	p, ok := ctx.Value(passKey{}).(*pass)
	if !ok {
		return nil
	}
	b := p.budget
	for {
		b.mu.Lock()
		if p.released {
			b.mu.Unlock()
			return errors.New("device reservation ended with the job pass")
		}
		if identity == "" || (p.identity != "" && p.identity != identity) {
			b.mu.Unlock()
			return errors.New("device identity missing or changed during job pass")
		}
		if p.identity == identity {
			b.mu.Unlock()
			return nil
		}
		if err := ctx.Err(); err != nil {
			b.mu.Unlock()
			return err
		}
		busy := b.devices[identity]
		if busy == nil {
			if b.devices == nil {
				b.devices = make(map[string]chan struct{})
			}
			b.devices[identity] = make(chan struct{})
			p.identity = identity
			b.mu.Unlock()
			return nil
		}
		b.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
