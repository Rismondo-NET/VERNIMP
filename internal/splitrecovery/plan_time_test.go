package splitrecovery

import (
	"math"
	"testing"
	"time"
)

func TestPlanCheckWindowBoundaries(t *testing.T) {
	p, _ := testPlan(t)
	p.PreviewMS, p.DeadlineMS = 1001, 1002
	start, end := time.UnixMilli(p.PreviewMS), time.UnixMilli(p.DeadlineMS)
	for _, tc := range []struct {
		name string
		now  time.Time
		want error
	}{
		{"zero time", time.Time{}, errPlan},
		{"before preview", start.Add(-time.Nanosecond), errPlan},
		{"preview", start, nil},
		{"within window", start.Add(time.Nanosecond), nil},
		{"last instant", end.Add(-time.Nanosecond).In(time.FixedZone("offset", 3600)), nil},
		{"deadline", end, errPlan},
		{"after deadline", end.Add(time.Nanosecond), errPlan},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.CheckWindow(tc.now); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPlanCheckWindowRequiresValidPlan(t *testing.T) {
	original, _ := testPlan(t)
	now := time.UnixMilli(original.PreviewMS + 1)
	for name, change := range map[string]func(*Plan){
		"missing preview":    func(p *Plan) { p.PreviewMS = 0 },
		"empty window":       func(p *Plan) { p.DeadlineMS = p.PreviewMS },
		"reversed window":    func(p *Plan) { p.DeadlineMS = p.PreviewMS - 1 },
		"stale schema":       func(p *Plan) { p.SchemaVersion-- },
		"missing projection": func(p *Plan) { p.ProjectionSHA256 = "" },
		"invalid audit head": func(p *Plan) { p.H0.Rows++ },
	} {
		t.Run(name, func(t *testing.T) {
			p := original
			change(&p)
			if p.CheckWindow(now) != errPlan {
				t.Fatal("invalid plan accepted")
			}
		})
	}
}

func TestPlanCheckWindowLongInterval(t *testing.T) {
	p, _ := testPlan(t)
	p.DeadlineMS = math.MaxInt64
	end := time.UnixMilli(p.DeadlineMS)
	if err := p.CheckWindow(end.Add(-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	if p.CheckWindow(end) != errPlan || p.CheckWindow(end.Add(time.Millisecond)) != errPlan {
		t.Fatal("accepted time at or beyond maximum deadline")
	}
}
