package processwork

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestPanicQuotesNoData(t *testing.T) {
	const secret = "answer of an unknown server"
	for want, f := range map[string]func(){
		"panic of type string":    func() { panic(secret) },
		"panic of type *errors.":  func() { panic(errors.New(secret)) },
		"index out of range [3]":  func() { _ = []int{1}[len(secret[:3])] },
		"nil pointer dereference": func() { var s *Share; s.closed = true },
	} {
		var err error
		func() { defer Contain(t.Context(), &err); f() }()
		var p *Panic
		if !errors.As(err, &p) || !strings.Contains(err.Error(), want) || strings.Contains(p.What+p.Stack, secret) || p.Stack == "" {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// A callback that panics, also in a goroutine of its own, ends alone. It runs
// again after a growing pause, and its group hears of each failure and of the
// first success after it.
func TestCallbackPanicStaysInItsGroup(t *testing.T) {
	clk := clock.NewFake(time.Unix(100, 0))
	s := NewScheduler(clk)
	sick, well := s.Group(t.Context()), s.Group(t.Context())
	defer func() { sick.Stop(); well.Stop() }()
	var mu sync.Mutex
	var heard []string
	hear := func(what string) { mu.Lock(); defer mu.Unlock(); heard = append(heard, what) }
	sick.Failed = func(_ context.Context, lane string, p *Panic) { hear("failed " + lane) }
	sick.Worked = func(_ context.Context, lane string) { hear("worked " + lane) }
	well.Failed = func(context.Context, string, *Panic) { t.Error("another group heard of it") }
	runs, healthy := make(chan int, 1), make(chan int, 1)
	n := 0
	sick.Every("work", 0, time.Second, func(ctx context.Context) {
		n++
		defer func(n int) { runs <- n }(n)
		switch {
		case n <= 2:
			panic("first")
		case n == 3:
			var wg sync.WaitGroup
			wg.Go(func() { defer Contain(ctx, nil); panic("in a part") })
			wg.Wait()
		}
	})
	well.Every("work", 0, time.Second, func(context.Context) { healthy <- 1 })
	step := func(d time.Duration, runsNow bool) {
		t.Helper()
		clk.Advance(d)
		s.dispatch()
		receive(t, healthy)
		if runsNow {
			receive(t, runs)
		} else if len(runs) != 0 {
			t.Fatal("it did not wait")
		}
		for { // until both are back in the list
			s.mu.Lock()
			idle := len(s.running) == 0 && len(s.pending) == 2
			s.mu.Unlock()
			if idle {
				return
			}
			if clock.Real().Sleep(t.Context(), time.Millisecond) != nil {
				t.Fatal("a callback did not come back")
			}
		}
	}
	step(0, true)              // 1 fails: 5 s
	step(4*time.Second, false) //
	step(1*time.Second, true)  // 2 fails: 10 s
	step(9*time.Second, false)
	step(1*time.Second, true)   // 3 fails in a part: 20 s
	step(19*time.Second, false) //
	step(1*time.Second, true)   // 4 works: 1 s again
	step(1*time.Second, true)
	if got := strings.Join(heard, ", "); got != "failed work, failed work, failed work, worked work" {
		t.Error(got)
	}
}

func TestPauseGrowsAndEnds(t *testing.T) {
	last := time.Duration(0)
	for n := 1; n < 100; n++ {
		d := Pause(n)
		if d < last || d > longPause {
			t.Fatal(n, d)
		}
		last = d
	}
	if Pause(1) != firstPause || last != longPause {
		t.Fatal(Pause(1), last)
	}
}

func TestKeepStartsALoopAgain(t *testing.T) {
	clk := clock.NewFake(time.Unix(100, 0))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	events, done := make(chan int, 4), make(chan int, 1)
	n := 0
	go func() {
		Keep(ctx, clk, func(ctx context.Context) {
			if n++; n == 1 {
				panic("once")
			}
			events <- 2
			<-ctx.Done()
		}, func(*Panic) { events <- 1 }, func() { events <- 3 })
		done <- 1
	}()
	until := func(want int) {
		t.Helper()
		for {
			select {
			case got := <-events:
				if got != want {
					t.Fatalf("got %d, want %d", got, want)
				}
				return
			case <-clock.Real().After(time.Millisecond):
				clk.Advance(time.Second)
			}
		}
	}
	until(1)
	until(2)
	until(3)
	cancel()
	receive(t, done)
}

// Twelve tenants look at networks for hours. Everyone's work goes on at once,
// every scan gets its turn, and a tenant's own scan does not hold back its own
// work.
func TestTwelveBusyTenants(t *testing.T) {
	clk := clock.NewFake(time.Unix(100, 0))
	var b Budget
	var cells []*Share
	for range 12 {
		cells = append(cells, b.Register())
	}
	turns := make([]int, len(cells))
	var held []*Place
	for range 120 {
		for i, c := range cells {
			if p := c.Try(clk, Observe); p != nil {
				held = append(held, p)
				turns[i]++
			}
		}
		if len(held) != Capacity {
			t.Fatalf("%d scans run, want %d", len(held), Capacity)
		}
		worked := map[int]bool{}
		for range 3 {
			var now []*Place
			for i, c := range cells {
				if !worked[i] {
					if p := c.Try(clk, Work); p != nil {
						now, worked[i] = append(now, p), true
					}
				}
			}
			for _, p := range now {
				p.Leave()
			}
		}
		if len(worked) != len(cells) {
			t.Fatalf("only %d tenants got a place for their work in three rounds", len(worked))
		}
		held[0].Leave() // one pass ends per round
		held = held[1:]
	}
	low, high := turns[0], turns[0]
	for _, n := range turns {
		low, high = min(low, n), max(high, n)
	}
	if low == 0 || high-low > 1 {
		t.Errorf("the turns are not fair: %v", turns)
	}
}

// Passes that hang keep the others waiting for a limited time only, and they
// never run beyond the share of their tenant, whatever time passes.
func TestHangingPassesStayInTheirShare(t *testing.T) {
	for cells, peak := range map[int]int{1: 4, 2: 6, 3: 6, 4: 4, 9: 9} {
		clk := clock.NewFake(time.Unix(100, 0))
		var b Budget
		var shares []*Share
		for range cells {
			shares = append(shares, b.Register())
		}
		own := make([]int, cells)
		var places []*Place
		for interval := range 10 {
			started := 0
			for range 10 {
				for i, s := range shares {
					if p := s.Try(clk, Work); p != nil {
						places = append(places, p)
						own[i]++
						started++
					}
				}
			}
			if started > Capacity {
				t.Errorf("%d tenants: %d passes started in interval %d", cells, started, interval)
			}
			clk.Advance(placeTime)
		}
		if len(places) != peak {
			t.Errorf("%d tenants: %d passes run at once, want %d", cells, len(places), peak)
		}
		for i, n := range own {
			if n != peak/cells {
				t.Errorf("%d tenants: tenant %d has %d passes, want %d", cells, i, n, peak/cells)
			}
		}
		// One that ends helps its own tenant only.
		places[0].Leave()
		for i, s := range shares {
			if got := s.Try(clk, Work) != nil; got != (s == places[0].share) {
				t.Errorf("%d tenants: tenant %d got a place: %t", cells, i, got)
			}
		}
	}
}

// Slow callbacks keep the other groups from the lane for a limited time only,
// and each group runs one callback of a lane at a time.
func TestSlowCallbacksGiveTheLaneBack(t *testing.T) {
	const groups = 11
	clk := clock.NewFake(time.Unix(100, 0))
	s := NewScheduler(clk)
	started, release := make(chan int, 4*groups), make(chan struct{})
	var all []*Group
	for i := range groups {
		g := s.Group(t.Context())
		all = append(all, g)
		for range 2 {
			g.Every("work", 0, time.Hour, func(context.Context) { started <- i; <-release })
		}
	}
	seen := map[int]bool{}
	for _, want := range []int{4, 4, 3, 0, 0} {
		next := s.dispatch()
		for range want {
			i := receive(t, started)
			if seen[i] {
				t.Fatalf("group %d runs two callbacks of a lane", i)
			}
			seen[i] = true
		}
		if s.dispatch(); len(started) != 0 {
			t.Fatal("too many callbacks started")
		}
		if want == Capacity && !next.Equal(clk.Now().Add(laneTime)) {
			t.Fatalf("the next look is at %s", next)
		}
		clk.Advance(laneTime)
	}
	close(release)
	for _, g := range all {
		g.Stop()
	}
	if len(s.running) != 0 {
		t.Errorf("%d callbacks counted after all ended", len(s.running))
	}
}

// A callback that waits for something that never comes ends by its context. Its
// group hears of it.
func TestOverlongCallbackEnds(t *testing.T) {
	s := NewScheduler(clock.NewFake(time.Unix(100, 0)))
	s.limit = 10 * time.Millisecond
	g := s.Group(t.Context())
	defer g.Stop()
	heard := make(chan int, 1)
	g.Failed = func(_ context.Context, _ string, p *Panic) {
		if p.Late {
			heard <- 1
		}
	}
	g.Every("work", 0, time.Hour, func(ctx context.Context) { <-ctx.Done() })
	s.dispatch()
	receive(t, heard)
}
