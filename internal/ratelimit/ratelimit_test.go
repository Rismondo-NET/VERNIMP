package ratelimit

import (
	"fmt"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestBucketSpendsAndRefillsOnTheInjectedClock(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	l := &Limiter{Clock: clk, Burst: 3, Every: 10 * time.Second}
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("request %d refused inside the burst", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok || wait < 9*time.Second || wait > 10*time.Second {
		t.Fatalf("fourth request: %v after %v", ok, wait)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Error("another source is limited by the first")
	}
	clk.Advance(10 * time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("no token after the interval")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Error("more than one token after one interval")
	}
	l.Refund("a")
	if ok, _ := l.Allow("a"); !ok {
		t.Error("a refunded token was not usable")
	}
	// A clock that is set back by a day must not close the bucket for a day.
	clk.Advance(-24 * time.Hour)
	if ok, wait := l.Allow("a"); ok || wait > 10*time.Second {
		t.Errorf("after the clock was set back: %v after %v", ok, wait)
	}
	clk.Advance(10 * time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("no token after the interval of the clock that was set back")
	}
	clk.Advance(24 * time.Hour)
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatal("the bucket did not fill up again")
		}
	}
	if ok, _ := l.Allow("a"); ok {
		t.Error("the bucket holds more than its burst")
	}
}

// A flood of sources cannot grow the table, and an exhausted source cannot
// start over by making the table forget it.
func TestMemoryIsBoundedAndAnExhaustedSourceStaysExhausted(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	l := &Limiter{Clock: clk, Burst: 2, Every: time.Hour, MaxKeys: 50}
	for i := 0; i < 2; i++ {
		l.Allow("victim")
	}
	if ok, _ := l.Allow("victim"); ok {
		t.Fatal("the victim is not exhausted")
	}
	for i := 0; i < 10000; i++ {
		l.Allow(fmt.Sprintf("spray-%d", i))
	}
	if n := l.Sources(); n > 51 {
		t.Errorf("%d buckets held, the bound is 50 plus the shared one", n)
	}
	if ok, _ := l.Allow("victim"); ok {
		t.Error("spraying sources gave the exhausted source a fresh bucket")
	}
}

// Finding 10 of the second review: addresses of one IPv6 /64 are one source.
func TestIPv6SourcesAreKeyedByTheir64(t *testing.T) {
	a, b := SourceKey("2001:db8:1:2::1"), SourceKey("2001:db8:1:2:ffff:ffff:ffff:ffff")
	if a != b {
		t.Errorf("one /64, two keys: %s %s", a, b)
	}
	if SourceKey("2001:db8:1:3::1") == a {
		t.Error("two /64s share a key")
	}
	if SourceKey("192.0.2.7") != "192.0.2.7" || SourceKey("::ffff:192.0.2.7") != "192.0.2.7" {
		t.Errorf("IPv4 keys: %s %s", SourceKey("192.0.2.7"), SourceKey("::ffff:192.0.2.7"))
	}
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	l := &Limiter{Clock: clk, Burst: 3, Every: time.Hour, MaxKeys: 50}
	for i := 0; i < 3; i++ {
		l.Allow(SourceKey(fmt.Sprintf("2001:db8:1:2:%x::1", i+1)))
	}
	if ok, _ := l.Allow(SourceKey("2001:db8:1:2:99::1")); ok {
		t.Error("a new address in an exhausted /64 got a fresh bucket")
	}
	if n := l.Sources(); n != 1 {
		t.Errorf("%d buckets for one /64", n)
	}
}

// A source that has signed in keeps a bucket of its own: a spray of strangers
// that fills the table and drains the shared bucket does not lock it out.
func TestSourceThatSignedInIsNotPushedIntoTheSharedBucket(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	l := &Limiter{Clock: clk, Burst: 2, Every: time.Hour, MaxKeys: 50}
	if ok, _ := l.Allow("admin"); !ok {
		t.Fatal("first attempt refused")
	}
	l.Refund("admin") // the sign-in succeeded
	for i := 0; i < 10000; i++ {
		l.Allow(fmt.Sprintf("spray-%d", i))
	}
	// The shared bucket is empty for strangers.
	if ok, _ := l.Allow("stranger"); ok {
		t.Fatal("the shared bucket was not exhausted by the spray")
	}
	for i := 0; i < 2; i++ {
		if ok, _ := l.Allow("admin"); !ok {
			t.Fatalf("the admin's address was refused at attempt %d", i+1)
		}
		l.Refund("admin")
	}
	// Trust is not unlimited: a source that keeps failing is limited as any other.
	for i := 0; i < 2; i++ {
		l.Allow("admin")
	}
	if ok, _ := l.Allow("admin"); ok {
		t.Error("a trusted source is not limited at all")
	}
	// And the set of trusted sources is bounded.
	for i := 0; i < 1000; i++ {
		k := fmt.Sprintf("good-%d", i)
		l.Allow(k)
		l.Refund(k)
	}
	if n := len(l.trusted); n > maxTrusted {
		t.Errorf("%d trusted sources", n)
	}
}

// An agent that waits at the server is a request of some seconds. The time it
// takes counts for its source like any other, so polls in a row never use the
// source up for its neighbours.
func TestALongRequestLosesNoTokens(t *testing.T) {
	for _, known := range []bool{false, true} {
		clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		l := &Limiter{Clock: clk, Burst: 10, Every: time.Second}
		if known {
			l.Allow("a")
			l.Refund("a")
		}
		for range 10 { // spent by others behind the same address
			if ok, _ := l.Allow("a"); !ok {
				t.Fatal("refused inside the burst")
			}
		}
		clk.Advance(time.Second)
		if ok, _ := l.Allow("a"); !ok {
			t.Fatal("no token after the interval")
		}
		clk.Advance(6 * time.Second)
		l.Refund("a")
		for i := range 7 {
			if ok, _ := l.Allow("a"); !ok {
				t.Fatalf("known %v: only %d tokens after a request of six seconds", known, i)
			}
		}
		if ok, _ := l.Allow("a"); ok {
			t.Fatal("more tokens than the time brought")
		}
	}
}
