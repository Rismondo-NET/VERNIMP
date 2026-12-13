package clock

import (
	"context"
	"testing"
	"time"
)

func TestFakeAdvanceWakesSleepers(t *testing.T) {
	start := Real().Now()
	f := NewFake(start)
	ch := f.After(10 * time.Second)
	f.Advance(9 * time.Second)
	select {
	case <-ch:
		t.Fatal("woke early")
	default:
	}
	f.Advance(time.Second)
	select {
	case got := <-ch:
		if !got.Equal(start.Add(10 * time.Second)) {
			t.Fatalf("wrong time %v", got)
		}
	default:
		t.Fatal("did not wake")
	}
}

func TestFakeSleepHonoursContext(t *testing.T) {
	f := NewFake(Real().Now())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.Sleep(ctx, time.Hour); err == nil {
		t.Fatal("expected context error")
	}
}

func TestSetNeverGoesBackwards(t *testing.T) {
	start := Real().Now()
	f := NewFake(start)
	f.Set(start.Add(-time.Hour))
	if !f.Now().Equal(start) {
		t.Fatal("clock moved backwards")
	}
}
