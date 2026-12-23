package lifecycle

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

// Keep a single schedule in progress under the update admission held by Run.
// A fast pass still dispatches immediately. During slow CA or device reads,
// dispatch already admitted work every interval through the same engine gates
// and locks. Only a completed pass may refresh the scheduler heartbeat.
func (s *Service) runSchedulerPass(ctx context.Context, interval time.Duration) {
	next := s.Clock.After(interval)
	done := make(chan error, 1)
	go func() {
		var err error
		defer func() { done <- err }()
		defer processwork.Contain(ctx, &err)
		err = s.Schedule(ctx)
		if err != nil && ctx.Err() == nil {
			s.Log.Error("schedule failed", "error", err.Error())
		}
		if err := s.Audit.Flush(ctx, false); err != nil && ctx.Err() == nil {
			s.Log.Error("audit summary failed", "error", err.Error())
		}
	}()

	healthy := true
	for {
		complete := false
		select {
		case <-ctx.Done():
			<-done // join before releasing the update gate or closing the database
			return
		case err := <-done:
			complete = true
			healthy = healthy && err == nil
		case <-next:
		}
		if ctx.Err() == nil {
			if _, err := s.Engine.Tick(ctx); err != nil && ctx.Err() == nil {
				healthy = false
				s.Log.Error("engine tick failed", "error", err.Error())
			}
		}
		if complete {
			if s.SchedulerResult != nil && ctx.Err() == nil {
				s.SchedulerResult(healthy)
			}
			return
		}
		next = s.Clock.After(interval)
	}
}
