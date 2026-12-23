package agent

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
)

// An identity that the server does not accept for work is good for asking for
// a new one, and what the server says about it decides what comes next.
func TestLoopRecoversItsIdentity(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		answer    Reply
		condition string
		delay     time.Duration
	}{
		"new identity": {Reply{Status: 200, Expiry: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)}, "connecting", 2 * time.Second},
		"waits":        {Reply{Status: 409}, "server_hold", retryCeiling},
		"refused":      {Reply{Status: 401}, "", retryCeiling},
	} {
		after := func(delay time.Duration) bool {
			return delay == x.delay || x.delay == retryCeiling && delay > retryCeiling-time.Minute && delay < retryCeiling
		}
		// Refused although it has not expired, as after a restore.
		next := "renew" // in the place of the poll, until there is an identity
		if x.answer.Status == 200 {
			next = "poll"
		}
		l, _ := testLoop(t, replyStep{"poll", Reply{Status: 401}, 0}, replyStep{"renew", x.answer, 0}, replyStep{next, Reply{Status: 503}, 0})
		if delay, err := l.cycle(t.Context()); err != nil || delay <= retryCeiling-time.Minute || delay > retryCeiling || l.Status().Condition != "authentication_refused" {
			t.Errorf("%s: %v %q %v", name, delay, l.Status().Condition, err)
		}
		delay, err := l.cycle(t.Context())
		want := x.condition
		if want == "" {
			want = "authentication_refused"
		}
		if err != nil || !after(delay) || l.Status().Condition != want {
			t.Errorf("%s: %v %q %v", name, delay, l.Status().Condition, err)
		}
		if _, err := l.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Expired: no poll, which could not be accepted.
		l, c := testLoop(t, replyStep{"renew", x.answer, 0})
		c.Set(l.expiry)
		delay, err = l.cycle(t.Context())
		if want = x.condition; want == "" {
			want = "identity_expired"
		}
		if err != nil || !after(delay) || l.Status().Condition != want {
			t.Errorf("%s, expired: %v %q %v", name, delay, l.Status().Condition, err)
		}
	}
	// Without the server it keeps trying, with short waits.
	l, c := testLoop(t, replyStep{"renew", Reply{Failure: "transport"}, 0}, replyStep{"renew", Reply{Status: 200, Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}, 0}, replyStep{"poll", Reply{Status: 204}, 0})
	c.Set(l.expiry.Add(400 * 24 * time.Hour))
	for range 3 {
		if delay, err := l.cycle(t.Context()); err != nil || delay > time.Minute {
			t.Fatalf("%v %v", delay, err)
		}
	}
	if l.Status().Condition != "connected" {
		t.Fatalf("%+v", l.Status())
	}
}

// The next request can be five minutes away. What the first refusal shows is the
// clock, if that is the reason, and nothing about it if it is not.
func TestRefusedPollNamesAWrongClock(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		name      string
		left      time.Duration // of the identity, at the time of this host
		offset    time.Duration
		condition string
	}{
		{"behind, and the identity has ended", 2 * time.Hour, -2 * time.Hour, "clock_wrong"},
		{"behind, and the identity goes on", 3 * time.Hour, -2 * time.Hour, "authentication_refused"},
		{"ahead", time.Hour, 2 * time.Hour, "authentication_refused"},
		{"right", time.Hour, 0, "authentication_refused"},
	} {
		l, c := testLoop(t, replyStep{"poll", Reply{Status: 401, ClockOffset: int64(x.offset / time.Second)}, 0})
		l.expiry = c.Now().Add(x.left)
		if _, err := l.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := l.Status(); got.Condition != x.condition || got.ClockOff() != x.offset {
			t.Errorf("%s: %s, off by %v", x.name, got.Condition, got.ClockOff())
		}
	}
}

// 500 agents behind one address, against the limit that the worker listener has
// for an address (internal/httpapi/worker.go). The server fails for an hour, or
// for a few minutes: a host without contact for five minutes raises an alert.
func TestManyAgentsBehindOneAddress(t *testing.T) {
	t.Parallel()
	const agents = 500
	begin := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	good := Reply{Status: 200, Expiry: begin.Add(25 * 24 * time.Hour)}
	for _, x := range []struct {
		name        string
		poll, renew Reply
		healthy     int // that many agents the server never refuses
		outage      time.Duration
		hangs       time.Duration // a request without an answer
	}{
		{"refuses everybody", Reply{Status: 401}, Reply{Status: 401}, 0, time.Hour, 0},
		{"waits for an administrator", Reply{Status: 401}, Reply{Status: 409}, 0, time.Hour, 0},
		{"renews and refuses every poll", Reply{Status: 401}, good, 0, time.Hour, 0},
		{"does not work", Reply{Status: 503}, Reply{Status: 503}, 0, time.Hour, 0},
		{"does not answer", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, time.Hour, 0},
		{"does not answer for 3 minutes", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, 3 * time.Minute, 0},
		{"hangs for 3 minutes", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, 3 * time.Minute, requestBudget},
		{"does not answer for 4 minutes", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, 4 * time.Minute, 0},
		// 35 s idle before it and 25 s until the return: a whole four minutes would be the limit itself.
		{"hangs for 3 minutes and 45 seconds", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, 225 * time.Second, requestBudget},
		{"does not answer for 5 minutes", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, 5 * time.Minute, 0},
		{"hangs for 5 minutes", Reply{Failure: "transport"}, Reply{Failure: "transport"}, 0, 5 * time.Minute, requestBudget},
		{"refuses half of them", Reply{Status: 401}, Reply{Status: 401}, agents / 2, time.Hour, 0},
		{"works", Reply{}, Reply{}, agents, time.Hour, 0},
	} {
		c := clock.NewFake(begin)
		limit := ratelimit.Limiter{Clock: c, Burst: 120, Every: 500 * time.Millisecond}
		fails, works := begin.Add(10*time.Minute), begin.Add(10*time.Minute+x.outage)
		loops, next, answered := make([]*Loop, agents), make([]time.Time, agents), make([]time.Time, agents)
		var sent, limited, silent, first, fullest int // first: in the minute after the failure
		var second time.Time
		var inSecond int
		var gap, back time.Duration
		for i := range agents {
			next[i], answered[i] = begin.Add(time.Duration(i)*70*time.Millisecond), begin
			loops[i] = NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
				now := c.Now()
				failing := !now.Before(fails) && now.Before(works)
				if failing {
					sent++
				} else if !now.Before(works) && now.Before(works.Add(time.Minute)) {
					first++
					if !now.Equal(second) {
						second, inSecond = now, 0
					}
					inSecond++
					fullest = max(fullest, inSecond)
				}
				answer := x.poll
				if req.Action == "renew" {
					answer = x.renew
				}
				if failing && i >= x.healthy && answer.Failure != "" {
					return answer, nil
				}
				if ok, wait := limit.Allow("address"); !ok {
					if i < x.healthy || !failing && x.poll.Failure != "" {
						limited++
					}
					return Reply{Status: 429, RetryAfter: int((wait + time.Second - 1) / time.Second)}, nil
				}
				if failing && i >= x.healthy && answer.Status != 200 {
					return answer, nil
				}
				limit.Refund("address") // as the listener does for what it accepts
				if req.Action == "renew" {
					return good, nil
				}
				if i < x.healthy {
					gap = max(gap, now.Sub(answered[i]))
				} else if !now.Before(works) && answered[i].Before(works) {
					back = max(back, now.Sub(works))
					if now.Sub(answered[i]) >= 5*time.Minute { // workerchan.SilentAfter
						silent++
					}
				}
				answered[i] = now
				return Reply{Status: 204}, nil
			}, "1", Reply{Expiry: good.Expiry})
		}
		for now := begin; now.Before(works.Add(10 * time.Minute)); now = now.Add(time.Second) {
			for i, l := range loops {
				if next[i].After(now) {
					continue
				}
				c.Set(now)
				delay, err := l.cycle(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				next[i] = now.Add(delay)
				if x.poll.Failure != "" && !now.Before(fails) && now.Before(works) {
					next[i] = next[i].Add(x.hangs)
				}
			}
		}
		t.Logf("%s: %d requests meanwhile, back after %v, %d silent; %d requests in the first minute, %d in one second; healthy ones: %d refused, %v without an answer",
			x.name, sent, back, silent, first, fullest, limited, gap)
		if x.healthy == 0 && x.poll.Status != 0 && sent > 30*agents {
			t.Errorf("%s: %d requests in an hour", x.name, sent)
		}
		if x.poll.Failure != "" && (back > 26*time.Second || limited != 0 || x.outage <= 4*time.Minute && silent != 0) {
			t.Errorf("%s: back after %v, %d refused, %d silent", x.name, back, limited, silent)
		}
		for i := range agents {
			if answered[i].Before(works) {
				t.Fatalf("%s: agent %d did not come back", x.name, i)
			}
		}
		if back > 5*time.Minute || gap > 5*time.Minute || x.healthy == agents && limited != 0 {
			t.Errorf("%s: back after %v, healthy ones waited %v and were refused %d times", x.name, back, gap, limited)
		}
	}
}

// A trial that reaches the server too late is undone, so it keeps asking.
func TestUpdateTrialKeepsShortWaits(t *testing.T) {
	t.Parallel()
	var steps []replyStep
	for range 12 {
		steps = append(steps, replyStep{"poll", Reply{Status: 503}, 0})
	}
	l, _ := testLoop(t, steps...)
	l.updater = &testUpdater{pending: updatePoll{ID: "wau_1"}}
	for range steps {
		if delay, err := l.cycle(t.Context()); err != nil || delay > 16*time.Second {
			t.Fatalf("%v %v", delay, err)
		}
	}
}

func TestLoopChangesTheRoot(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	var said []string
	var tried int
	change := Reply{Failure: "transport", RootFailure: "certificate"}
	poll := Reply{Status: 204, AgentRoot: "offer"}
	l := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
		switch req.Action {
		case "poll":
			said = append(said, req.AgentRoot)
			return poll, nil
		case "root":
			if req.AgentRoot != "offer" {
				t.Fatalf("changes to %q", req.AgentRoot)
			}
			tried++
			return change, nil
		case "finish":
			return Reply{Status: 204}, nil
		case "execute":
			return Reply{}, nil
		}
		t.Fatal(req.Action)
		return Reply{}, nil
	}, "1", Reply{Expiry: c.Now().Add(60 * 24 * time.Hour)})
	cycle := func() {
		t.Helper()
		if _, err := l.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	cycle()
	if tried != 0 || said[0] != "" {
		t.Fatal("a backend that cannot change was asked to")
	}
	l.root = "ready"
	// Not together with work.
	poll = Reply{Status: 200, LeaseSeconds: 12, AgentRoot: "offer"}
	cycle()
	if tried != 0 {
		t.Fatal("changed the root with a lease open")
	}
	poll = Reply{Status: 204, AgentRoot: "offer"}
	cycle()
	cycle()
	if tried != 1 || said[2] != "ready" || said[3] != "certificate" {
		t.Fatalf("tried %d times, said %q", tried, said)
	}
	// Ever longer waits, up to an hour, and the ordinary work goes on.
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour} {
		before := tried
		c.Advance(wait - time.Second)
		cycle()
		c.Advance(time.Second)
		if tried != before {
			t.Fatalf("again before %v", wait)
		}
		cycle()
		if tried != before+1 {
			t.Fatalf("not again after %v", wait)
		}
	}
	for want, answer := range map[string]Reply{"refused": {Status: 401}, "connection": {Failure: "transport"}} {
		change = answer
		c.Advance(time.Hour)
		cycle()
		cycle()
		if got := said[len(said)-1]; got != want {
			t.Fatalf("said %q, want %q", got, want)
		}
	}
	change = Reply{Status: 200, Expiry: c.Now().Add(90 * 24 * time.Hour)}
	c.Advance(time.Hour)
	cycle()
	poll = Reply{Status: 204}
	cycle()
	if !l.expiry.Equal(change.Expiry) || said[len(said)-1] != "ready" {
		t.Fatal("the change was not taken over")
	}
}
