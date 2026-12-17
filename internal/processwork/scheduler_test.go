package processwork

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func receive(t *testing.T, ch <-chan int) int {
	t.Helper()
	select {
	case n := <-ch:
		return n
	case <-clock.Real().After(5 * time.Second):
		t.Fatal("callback did not run")
		return 0
	}
}

func TestSharedDeadlineAndGroupStop(t *testing.T) {
	clk := clock.NewFake(time.Unix(100, 0))
	s := NewScheduler(clk)
	ctx, cancel := context.WithCancel(t.Context())
	joined := make(chan struct{})
	defer func() { cancel(); <-joined }()
	events := make(chan int, 10)
	a, b, c := s.Group(ctx), s.Group(ctx), s.Group(ctx)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		a.Stop()
		b.Stop()
		c.Stop()
	}()
	a.Every("work", 0, time.Second, func(ctx context.Context) { events <- 1; <-ctx.Done(); events <- 4; <-release })
	b.Every("work", time.Second, time.Second, func(ctx context.Context) { events <- 2 })
	c.Every("work", 2*time.Second, time.Second, func(ctx context.Context) { events <- 3 })
	go func() { defer close(joined); s.Run(ctx) }()
	if receive(t, events) != 1 || clk.Waiters() > 1 {
		t.Fatal("not one initial deadline")
	}
	done := make(chan int, 1)
	go func() { a.Stop(); done <- 5 }()
	if receive(t, events) != 4 {
		t.Fatal("cell not cancelled")
	}
	select {
	case <-done:
		t.Fatal("stop did not wait")
	default:
	}
	clk.Advance(time.Second)
	if receive(t, events) != 2 {
		t.Fatal("other cell stalled")
	}
	b.Stop()
	close(release)
	receive(t, done)
	clk.Advance(time.Second)
	if receive(t, events) != 3 {
		t.Fatal("removed cell ran again")
	}
	c.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) != 0 || s.running["work"] != 0 {
		t.Fatal("registrations survived stop")
	}
}

func TestBoundedLaneAndIndependentWatchdog(t *testing.T) {
	clk := clock.NewFake(time.Unix(100, 0))
	s := NewScheduler(clk)
	events := make(chan int, 101)
	unblock := make(chan struct{})
	g := s.Group(t.Context())
	for range 100 {
		g.Every("work", 0, time.Second, func(context.Context) { events <- 1; <-unblock })
	}
	g.Every("watchdog", 0, time.Second, func(context.Context) { events <- 2 })
	s.dispatch()
	close(unblock)
	g.Stop()
	var work, watch int
	for len(events) > 0 {
		switch <-events {
		case 1:
			work++
		case 2:
			watch++
		}
	}
	if work != Capacity || watch != 1 {
		t.Fatalf("work=%d watchdog=%d", work, watch)
	}
}

func TestTurnsOutnumberCapacity(t *testing.T) {
	var b Budget
	var cells []*Share
	for range 9 {
		cells = append(cells, b.Register())
	}
	for i, c := range cells {
		if c.Try() != (i < Capacity) {
			t.Fatal(i)
		}
	}
	// One slot keeps turning over; three blocked jobs cannot starve later cells.
	current := cells[0]
	for _, next := range cells[Capacity:] {
		current.Release()
		for range 20 {
			if current.Try() {
				t.Fatal("hot cell stole a reserved turn")
			}
		}
		if !next.Try() {
			t.Fatal("missed turn")
		}
		current = next
	}
	current.Release()
	cells[0].Withdraw()
	cells[4].Close()
	if !cells[5].Try() {
		t.Fatal("stale turn after withdrawal or close")
	}
}

func TestDevicePassRelease(t *testing.T) {
	var b Budget
	s := b.Register()
	ctx, unlock := s.Begin(t.Context())
	if err := LockDevice(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	unlock()
	if ctx.Value(passKey{}).(*pass).identity != "" {
		t.Error("finished pass retained its identity")
	}
	next, release := s.Begin(t.Context())
	if err := LockDevice(next, "one"); err != nil {
		t.Fatal(err)
	}
	unlock()
	if b.devices["one"] == nil {
		t.Fatal("old unlock released the next owner's reservation")
	}
	release()
	release()
	if LockDevice(ctx, "one") == nil {
		t.Fatal("finished pass accepted a stale re-entry")
	}
}

func TestDeviceCancelAndReuse(t *testing.T) {
	var b Budget
	s := b.Register()
	a, release := s.Begin(t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, done := s.Begin(ctx)
	defer done()
	if LockDevice(a, "one") != nil || LockDevice(a, "one") != nil || LockDevice(a, "two") == nil {
		t.Fatal("pass identity not stable")
	}
	cancel()
	if LockDevice(c, "one") != context.Canceled {
		t.Fatal("busy lock ignored cancellation")
	}
	release()
	if LockDevice(c, "one") != context.Canceled {
		t.Fatal("cancelled waiter claimed a released identity")
	}
	d, closePass := s.Begin(t.Context())
	defer closePass()
	if LockDevice(d, "one") != nil {
		t.Fatal("released identity not reusable")
	}
}
