package audit

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Refusals that anyone on the network can cause (anonymous requests, wrong
// passwords) are recorded in aggregate: the first one in a window per
// action, actor and source is a row of its own, and the rest of the window is
// one summary row with their count. A flood therefore costs a few rows, not
// one synchronous insert per request.

const (
	// DefaultAggregateWindow is the length of one aggregation window.
	DefaultAggregateWindow = time.Minute
	maxAggregates          = 4096
	overflowSource         = "other sources"
)

// maxNamed bounds how many distinct user names one summary row lists.
const maxNamed = 16

type aggregate struct {
	event      Event
	start      time.Time
	suppressed int
	// shared is set when the entry stands for several sources: it was created
	// after the table was full.
	shared bool
	// names are the distinct user names of the window, the first one included.
	names []string
	more  int // distinct names that did not fit
}

func (c *aggregate) addName(e Event) {
	n, _ := e.Detail["username"].(string)
	if n == "" || slices.Contains(c.names, n) {
		return
	}
	if len(c.names) >= maxNamed {
		c.more++
		return
	}
	c.names = append(c.names, n)
}

type aggregator struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[string]*aggregate
}

// SetAggregateWindow changes the window; zero restores the default.
func (w *Writer) SetAggregateWindow(d time.Duration) {
	w.agg.mu.Lock()
	defer w.agg.mu.Unlock()
	w.agg.window = d
}

func (a *aggregator) length() time.Duration {
	if a.window > 0 {
		return a.window
	}
	return DefaultAggregateWindow
}

// Aggregate records e, folding repeats from the same action, actor and source
// into the summary row of the window. Memory is bounded: past the limit,
// unseen sources share one entry.
func (w *Writer) Aggregate(ctx context.Context, e Event) error {
	source, _ := e.Detail["source"].(string)
	now := w.clk.Now()
	a := &w.agg
	a.mu.Lock()
	if a.entries == nil {
		a.entries = map[string]*aggregate{}
	}
	key := e.Action + "|" + e.Actor + "|" + source
	shared := false
	if _, known := a.entries[key]; !known && len(a.entries) >= maxAggregates {
		key = e.Action + "|" + e.Actor + "|" + overflowSource
		shared = true
	}
	cur, ok := a.entries[key]
	if ok && now.Sub(cur.start) < a.length() {
		cur.suppressed++
		cur.addName(e)
		a.mu.Unlock()
		return nil
	}
	var summary *Event
	if ok && cur.suppressed > 0 {
		s := summaryOf(*cur, now, a.length())
		summary = &s
	}
	fresh := &aggregate{event: e, start: now, shared: shared}
	fresh.addName(e)
	a.entries[key] = fresh
	a.mu.Unlock()
	if summary != nil {
		if err := w.Append(ctx, *summary); err != nil {
			return err
		}
	}
	return w.Append(ctx, e)
}

func summaryOf(a aggregate, now time.Time, window time.Duration) Event {
	source, _ := a.event.Detail["source"].(string)
	if a.shared {
		// The first event's source is only one of several: naming it would blame
		// it for refusals it did not cause.
		source = overflowSource
	}
	d := map[string]any{"count": a.suppressed, "source": source, "since_ms": store.Ms(a.start), "until_ms": store.Ms(now),
		"window_seconds": int(window / time.Second)}
	if len(a.names) > 0 {
		d["usernames"] = slices.Clone(a.names)
		if a.more > 0 {
			d["usernames_not_listed"] = a.more
		}
	}
	return Event{Actor: a.event.Actor, Action: a.event.Action + ".repeated", Outcome: a.event.Outcome, Detail: d}
}

// Flush writes the summary rows of the windows that have ended. With all set it
// writes every pending one, for a clean shutdown.
func (w *Writer) Flush(ctx context.Context, all bool) error {
	now := w.clk.Now()
	a := &w.agg
	a.mu.Lock()
	var out []Event
	var keys []string
	for k := range a.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cur := a.entries[k]
		if !all && now.Sub(cur.start) < a.length() {
			continue
		}
		if cur.suppressed > 0 {
			out = append(out, summaryOf(*cur, now, a.length()))
		}
		delete(a.entries, k)
	}
	a.mu.Unlock()
	for _, e := range out {
		if err := w.Append(ctx, e); err != nil {
			return fmt.Errorf("audit: summary of repeated refusals: %w", err)
		}
	}
	return nil
}
