// Package ratelimit holds token buckets keyed by the source of a request. The
// clock is injected and the memory is bounded: a flood of new sources cannot
// grow the table, and cannot make an existing source's bucket start over.
package ratelimit

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Limiter is a set of token buckets. A bucket holds up to Burst tokens and
// gains one every Every.
type Limiter struct {
	Clock   clock.Clock
	Burst   int
	Every   time.Duration
	MaxKeys int // at most this many sources are tracked; 0 means 4096

	mu      sync.Mutex
	buckets map[string]*bucket
	// trusted holds the sources that have signed in successfully. They have
	// buckets of their own that a flood of new sources can neither evict nor
	// push into the shared one: only a success puts a source here, and the set
	// is bounded.
	trusted map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// maxTrusted bounds the sources that are kept apart.
const maxTrusted = 256

// SourceKey is the key a client address is limited under. An IPv6 address is
// reduced to its /64: one subscriber normally holds a whole /64 and can use any
// address in it, so keying by the full address would give a single machine
// millions of buckets.
func SourceKey(addr string) string {
	a, err := netip.ParseAddr(strings.Trim(addr, "[]"))
	if err != nil {
		return addr
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a.WithZone(""), 64).Masked().String()
	}
	return a.String()
}

// overflow is the shared bucket of every source that does not fit in the table.
const overflow = "\x00overflow"

func (l *Limiter) maxKeys() int {
	if l.MaxKeys > 0 {
		return l.MaxKeys
	}
	return 4096
}

// refill brings a bucket up to date and returns it.
func (l *Limiter) refill(b *bucket, now time.Time) {
	if l.Every > 0 && now.After(b.at) {
		b.tokens = min(float64(l.Burst), b.tokens+float64(now.Sub(b.at))/float64(l.Every))
	}
	b.at = now // also when the clock was set back: the wait counts from now
}

// find returns the bucket of key, making room for it when the table is full:
// first by dropping buckets that have filled up again (a dropped one is the
// same as a new one), and when there are none, by sharing one bucket among all
// the sources that do not fit.
func (l *Limiter) find(key string, now time.Time) *bucket {
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	if b, ok := l.trusted[key]; ok {
		return b
	}
	if b, ok := l.buckets[key]; ok {
		return b
	}
	if len(l.buckets) >= l.maxKeys() {
		for k, b := range l.buckets {
			l.refill(b, now)
			if b.tokens >= float64(l.Burst) && k != overflow {
				delete(l.buckets, k)
			}
		}
	}
	if len(l.buckets) >= l.maxKeys() {
		if b, ok := l.buckets[overflow]; ok {
			return b
		}
		b := &bucket{tokens: float64(l.Burst), at: now}
		l.buckets[overflow] = b
		return b
	}
	b := &bucket{tokens: float64(l.Burst), at: now}
	l.buckets[key] = b
	return b
}

// Allow spends a token of key's bucket. When there is none it returns false
// and how long to wait for the next one.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Clock.Now()
	b := l.find(key, now)
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) * float64(l.Every))
	return false, max(wait, time.Second)
}

// Known reports whether key had a Refund: it proved itself before.
func (l *Limiter) Known(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.trusted[key]
	return ok
}

// Refund gives back a token that Allow spent for something that turned out to
// be legitimate, such as a sign-in that succeeded, and keeps the source apart
// from the ones that have not proved themselves: it gets a bucket of its own
// even when the table is full of strangers.
func (l *Limiter) Refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Clock.Now()
	if b, ok := l.trusted[key]; ok {
		l.refill(b, now) // the request may have taken a while
		b.tokens = min(float64(l.Burst), b.tokens+1)
		return
	}
	// The bucket it was spending from may be the shared one, whose tokens belong
	// to everybody: the source starts with a full bucket of its own instead.
	if b, ok := l.buckets[key]; ok {
		delete(l.buckets, key)
		l.refill(b, now)
		b.tokens = min(float64(l.Burst), b.tokens+1)
		l.keepApart(key, b, now)
		return
	}
	l.keepApart(key, &bucket{tokens: float64(l.Burst), at: now}, now)
}

func (l *Limiter) keepApart(key string, b *bucket, now time.Time) {
	if l.trusted == nil {
		l.trusted = map[string]*bucket{}
	}
	if len(l.trusted) >= maxTrusted {
		var oldest string
		var at time.Time
		for k, t := range l.trusted {
			if oldest == "" || t.at.Before(at) {
				oldest, at = k, t.at
			}
		}
		delete(l.trusted, oldest)
	}
	b.at = now
	l.trusted[key] = b
}

// Sources returns how many buckets are held.
func (l *Limiter) Sources() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
