package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

type testDrainServer struct {
	shutdown func(context.Context) error
	closed   bool
}

func (s *testDrainServer) Shutdown(ctx context.Context) error { return s.shutdown(ctx) }
func (s *testDrainServer) Close() error {
	s.closed = true
	return nil
}

func TestReloadDrainsRequestsWithoutProcessStopDeadline(t *testing.T) {
	t.Parallel()
	process, stop := context.WithCancel(t.Context())
	defer stop()
	// No wall-clock delay. Check which cancellation signal the listener
	// actually receives, even for requests lasting over ten seconds.
	srv := &testDrainServer{shutdown: func(ctx context.Context) error {
		if ctx.Done() != process.Done() {
			t.Error("reload imposed a separate shutdown deadline")
		}
		return nil
	}}
	if err := drainListener(process, true, srv); err != nil || srv.closed {
		t.Errorf("reload forced a close or returned an error: %v", err)
	}
}

func TestProcessStopBoundsDrainEvenDuringReload(t *testing.T) {
	t.Parallel()
	for _, reload := range []bool{false, true} {
		process, stop := context.WithCancel(t.Context())
		stop()
		calls := 0
		srv := &testDrainServer{shutdown: func(ctx context.Context) error {
			calls++
			if reload && calls == 1 {
				return ctx.Err()
			}
			deadline, ok := ctx.Deadline()
			if !ok || ctx.Err() != nil || deadline.Sub(clock.Real().Now()) > 10*time.Second {
				t.Error("process stop did not grant a bounded grace period")
			}
			return context.DeadlineExceeded
		}}
		err := drainListener(process, reload, srv)
		if !errors.Is(err, context.DeadlineExceeded) || !srv.closed {
			t.Errorf("reload=%t: stop did not force close on timeout: %v", reload, err)
		}
	}
}

func TestReloadReportsListenerFailure(t *testing.T) {
	t.Parallel()
	failure := errors.New("listener failed to close")
	srv := &testDrainServer{shutdown: func(context.Context) error { return failure }}
	if err := drainListener(t.Context(), true, srv); !errors.Is(err, failure) {
		t.Errorf("reload lost listener failure: %v", err)
	}
}
