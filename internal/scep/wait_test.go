package scep

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// openOrder is a request whose order at an AD CS CA runs, and its message.
func openOrder(t *testing.T) (*world, Profile, *message, []byte) {
	t.Helper()
	w := newWorld(t, store.EnvLab, nil)
	w.s.opts.AnswerWait = AnswerWait
	p, _ := w.profile("Laptops", AuthManual, nil)
	d := w.device(p, 1, "", "laptop.example.test")
	raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
	if got := d.send(raw); got.status != wire.PENDING {
		t.Fatalf("answer = %v", got)
	}
	now := store.Ms(w.clk.Now())
	for _, q := range []string{
		`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES('job_wait','issue','wait','certificate','cert','running','{}',0,?1,?1)`,
		`UPDATE scep_requests SET state='issuing',job_id='job_wait',updated_ms=?1`,
	} {
		_, err := w.s.db().Exec(q, now)
		w.ok(err)
	}
	m, err := parseMessage(raw)
	w.ok(err)
	m.turn = w.s.enter()
	p.Issuer = issuerADCS
	return w, p, m, raw
}

// steps lets each wait of the server take its time and runs f before it.
type steps struct {
	*clock.Fake
	slept int
	f     func(slept int)
}

func (s *steps) Sleep(ctx context.Context, d time.Duration) error {
	s.slept++
	if s.f != nil {
		s.f(s.slept)
	}
	s.Advance(d)
	return ctx.Err()
}

func TestTheFirstAnswerWaitsWithinItsBounds(t *testing.T) {
	t.Parallel()
	first := reply{status: wire.PENDING, renewal: true}
	w, p, m, _ := openOrder(t)
	c := &steps{Fake: w.clk}
	w.s.ca.Clock = c
	arrived := w.clk.Now()
	ask := func(ctx context.Context, what string, slept int, want error) {
		t.Helper()
		c.slept = 0
		got, err := w.s.awaitOrder(ctx, p, m, first, w.clk.Now())
		if c.slept != slept || !errors.Is(err, want) || want == nil && (got.status != first.status || !got.renewal) {
			t.Fatalf("%s: %+v, %v after %d steps, want %d", what, got, err, c.slept, slept)
		}
		if len(w.s.held) != 0 {
			t.Fatalf("%s: a place stays taken", what)
		}
	}
	// No turn is taken during the wait, so other devices are answered meanwhile.
	c.f = func(int) {
		if len(w.s.busy) != 0 {
			t.Error("a waiting device keeps its turn")
		}
	}
	// The time counts from the first request, also when the device repeats it.
	w.clk.Advance(AnswerWait / 2)
	ask(w.ctx, "a repetition", int(AnswerWait/2/waitStep), nil)
	ask(w.ctx, "an old order", 0, nil)
	if len(w.s.busy) != 1 {
		t.Fatal("the answer is made without a turn")
	}
	_, err := w.s.db().Exec(`UPDATE scep_requests SET created_ms=created_ms+3600000`)
	w.ok(err)

	for range maxWaiting {
		w.s.held <- struct{}{}
	}
	c.slept = 0
	if got, err := w.s.awaitOrder(w.ctx, p, m, first, w.clk.Now()); err != nil || got.status != wire.PENDING || c.slept != 0 || len(w.s.held) != maxWaiting {
		t.Fatalf("with every place taken: %+v, %v after %d steps", got, err, c.slept)
	}
	for range maxWaiting {
		<-w.s.held
	}

	for _, issuer := range []string{issuerACME, issuerVernimp} {
		p.Issuer = issuer
		ask(w.ctx, issuer, 0, nil)
	}
	p.Issuer = issuerADCS

	var over atomic.Bool
	c.f = func(slept int) { over.Store(slept >= 3) }
	ask(serverstop.With(w.ctx, over.Load), "the server stops", 3, nil)
	over.Store(false)
	w.s.opts.WorkHeld = func() (bool, error) { return over.Load(), nil }
	ask(w.ctx, "an update holds the work", 3, nil)
	w.s.opts.WorkHeld = nil
	ctx, leave := context.WithCancel(w.ctx)
	c.f = func(slept int) {
		if slept == 3 {
			leave()
		}
	}
	ask(ctx, "the device is gone", 3, errGone)
	if !w.clk.Now().After(arrived) {
		t.Fatal("no time passed")
	}
}

// The device that left gets nothing, and nothing is counted as a failure.
func TestADeviceThatLeftIsNoError(t *testing.T) {
	t.Parallel()
	w, p, _, _ := openOrder(t)
	out := httptest.NewRecorder()
	w.s.failed(out, httptest.NewRequest("POST", "/scep/"+p.ID, nil), p, errGone)
	if out.Body.Len() != 0 || len(out.Header()) != 0 {
		t.Fatalf("answer = %v %s", out.Header(), out.Body)
	}
}

// slowBody takes its time and then has the message.
type slowBody struct {
	io.Reader
	late func()
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.late != nil {
		b.late()
		b.late = nil
	}
	return b.Reader.Read(p)
}

// The device counts from its first byte, so reading a slow body is part of the
// time, and the last step ends with it.
func TestTheWaitCountsFromTheArrival(t *testing.T) {
	t.Parallel()
	w, p, m, raw := openOrder(t)
	m.turn.leave()
	c := &steps{Fake: w.clk}
	w.s.ca.Clock = c
	const reading = 4*time.Second + 100*time.Millisecond
	arrived := w.clk.Now()
	body := &slowBody{bytes.NewReader(raw), func() {
		w.clk.Advance(reading)
		_, err := w.s.db().Exec(`UPDATE scep_requests SET created_ms=?`, store.Ms(w.clk.Now()))
		w.ok(err)
	}}
	out := httptest.NewRecorder()
	w.s.pkiOperation(out, httptest.NewRequest("POST", "/scep/"+p.ID+"?operation=PKIOperation", body), p, "", "192.0.2.1", arrived)
	if out.Code != 200 || c.slept != 32 || w.clk.Now().Sub(arrived) != AnswerWait {
		t.Fatalf("answer %d after %v and %d steps", out.Code, w.clk.Now().Sub(arrived), c.slept)
	}
}
