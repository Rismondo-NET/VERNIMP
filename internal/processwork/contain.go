package processwork

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// A goroutine without a recover ends the whole process when it panics, for
// every tenant. These helpers end only the pass, or the part of it, in which
// the panic happened:
//
//   - Contain ends a part: one probe, one message, one name lookup. The part
//     counts as failed. It never reports a success or a known outcome.
//   - Watch tells the owner of the pass that something in it panicked, so that
//     the owner raises one alert and waits longer before the next attempt.

// Panic says where a pass ended. It never holds the value of the panic, which
// can quote what a device, a server or a person sent.
type Panic struct {
	What, Stack string
	Late        bool // no panic: the pass was ended after PassLimit
}

func (p *Panic) Error() string { return "internal error (" + p.What + ")" }

// Recovered describes what recover returned.
func Recovered(r any) *Panic {
	var p *Panic
	if err, ok := r.(error); ok && errors.As(err, &p) {
		return p
	}
	p = &Panic{What: fmt.Sprintf("panic of type %T", r), Stack: string(debug.Stack())}
	if err, ok := r.(runtime.Error); ok {
		p.What = err.Error() // an index, a length or a type, never content
	}
	return p
}

type watchKey struct{}

type watched struct {
	mu    sync.Mutex
	first *Panic
}

// Watch follows the panics that Contain ends below the returned context.
func Watch(ctx context.Context) (context.Context, func() *Panic) {
	w := new(watched)
	return context.WithValue(ctx, watchKey{}, w), func() *Panic {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.first
	}
}

func note(ctx context.Context, p *Panic) {
	if w, ok := ctx.Value(watchKey{}).(*watched); ok {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.first == nil {
			w.first = p
		}
	}
}

// Contain is deferred directly in every goroutine that handles the data of a
// tenant or of a server VERNIMP does not know. It adds the panic to err.
func Contain(ctx context.Context, err *error) {
	if r := recover(); r != nil {
		p := Recovered(r)
		note(ctx, p)
		if err != nil {
			*err = errors.Join(*err, p)
		}
	}
}

type limitKey struct{}

// Limit ends a pass by its context after d. It works together with the pass:
// what ignores its context goes on and keeps its place.
func Limit(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return clock.WithTimeout(context.WithValue(ctx, limitKey{}, ctx), d)
}

// Owner is the context without the limit of its pass, for work that a pass
// starts and does not wait for.
func Owner(ctx context.Context) context.Context {
	if owner, ok := ctx.Value(limitKey{}).(context.Context); ok {
		return owner
	}
	return ctx
}

// Overlong returns an error if Limit ended the pass, and nil if the pass goes
// on or if its owner ended it.
func Overlong(ctx context.Context) error {
	if ctx.Err() != nil && Owner(ctx).Err() == nil {
		return errors.New("stopped because it took too long")
	}
	return nil
}

const (
	firstPause = 5 * time.Second
	longPause  = 15 * time.Minute
)

// Pause is the wait after so many failures in a row.
func Pause(failures int) time.Duration {
	d := firstPause
	for ; failures > 1 && d < longPause; failures-- {
		d *= 2
	}
	return min(d, longPause)
}

// Keep runs a loop of the installation until ctx ends or the loop returns. A
// loop that panics starts again after a growing pause. worked is called once
// it has run for longPause since then.
func Keep(ctx context.Context, clk clock.Clock, loop func(context.Context), failed func(*Panic), worked func()) {
	for failures := 0; ctx.Err() == nil; {
		began, stop := clk.Now(), func() {}
		if failures > 0 {
			ended := make(chan struct{})
			over := clk.After(longPause)
			stop = func() { close(ended) }
			go func() {
				defer Contain(ctx, nil)
				select {
				case <-over:
					worked()
				case <-ended:
				}
			}()
		}
		var err error
		func() {
			defer Contain(ctx, &err)
			loop(ctx)
		}()
		stop()
		var p *Panic
		if !errors.As(err, &p) {
			return
		}
		if clk.Now().Sub(began) > longPause {
			failures = 0
		}
		failures++
		failed(p)
		if clk.Sleep(ctx, Pause(failures)) != nil {
			return
		}
	}
}
