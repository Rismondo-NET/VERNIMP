// Package processwork owns the daemon's shared admission and periodic work.
// Nothing here knows a tenant name, database, job kind or target type.
package processwork

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const Capacity = 4

// A Lane is a set of places. Jobs of one lane never wait for those of another.
type Lane int

const (
	// Work changes something: issue, renew, deliver, roll back, revoke.
	Work Lane = iota
	// Observe only looks: scans, certificate transparency, monitoring. It can
	// take hours, so it never uses a place that work needs.
	Observe
	lanes
)

// placeTime is how long a running pass keeps others from the common places.
// Whoever waits for a slow server then delays only its own tenant: its share
// counts the pass until it ends.
const placeTime = 2 * time.Minute

// PassLimit ends a pass by its context. Every call of a pass has a limit of its
// own that is far shorter.
const PassLimit = 15 * time.Minute

// A Budget belongs to one process. The zero value is ready for use.
type Budget struct {
	mu      sync.Mutex
	cells   int
	running map[*Place]bool
	waiting [lanes][]*Share
	devices map[string]chan struct{}
}

// A Place belongs to one pass until it ends.
type Place struct {
	share *Share
	lane  Lane
	clock clock.Clock
	since time.Time
}

// Share is registered once per engine, before starting its scheduler.
type Share struct {
	budget *Budget
	closed bool
}

func (b *Budget) Register() *Share {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cells++
	return &Share{budget: b}
}

// Try returns a place or nil. It never queues a job snapshot or dispatches
// between ticks. Up to capacity reserve one place for every other registered
// cell, including idle cells. Above capacity give each cell one turn, FIFO among
// denied cells. This requires continued ticks; running work isn't preempted.
//
// Two numbers bound what runs. A share never has more passes than it could have
// if all others were idle, however long they take. All shares together have
// Capacity passes, not counting those older than placeTime. So no tenant can
// keep the others waiting, and no more than cells times share can run.
func (s *Share) Try(clk clock.Clock, l Lane) *Place {
	b := s.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.closed {
		return nil
	}
	var own, common int
	active := map[*Share]bool{}
	for p := range b.running {
		if p.lane != l {
			continue
		}
		if p.share == s {
			own++
		}
		if p.clock.Now().Sub(p.since) < placeTime {
			common++
			active[p.share] = true
		}
	}
	if own >= max(Capacity-b.cells, 0)+1 {
		return nil
	}
	if b.cells <= Capacity {
		// Count cells with work, not jobs: the third cell still gets its
		// first slot even when two peers have already started three jobs.
		if common >= Capacity || (own > 0 && common-len(active) >= Capacity-b.cells) {
			return nil
		}
	} else {
		pos := slices.Index(b.waiting[l], s)
		if pos < 0 {
			pos = len(b.waiting[l])
			b.waiting[l] = append(b.waiting[l], s)
		}
		if pos >= Capacity-common {
			return nil
		}
		b.waiting[l] = slices.Delete(b.waiting[l], pos, pos+1)
	}
	p := &Place{s, l, clk, clk.Now()}
	if b.running == nil {
		b.running = make(map[*Place]bool)
	}
	b.running[p] = true
	return p
}

// Leave gives the place back when its pass has ended.
func (p *Place) Leave() {
	b := p.share.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.running, p)
}

// Withdraw drops an unclaimed turn if this tick has no runnable job in l.
func (s *Share) Withdraw(l Lane) {
	b := s.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	b.leave(s, l)
}

// leave requires b.mu.
func (b *Budget) leave(s *Share, l Lane) {
	b.waiting[l] = slices.DeleteFunc(b.waiting[l], func(w *Share) bool { return w == s })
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
	for l := range lanes {
		if b.leave(s, l); b.cells <= Capacity {
			b.waiting[l] = nil
		}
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
