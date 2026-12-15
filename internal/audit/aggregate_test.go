package audit

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func denied(source string) Event {
	return Event{Actor: "anonymous", Action: "request.denied", Outcome: OutcomeDenied, Detail: map[string]any{"source": source, "path": "/x"}}
}

func TestRepeatedRefusalsFromOneSourceAreOneRowAndACount(t *testing.T) {
	t.Parallel()
	w, _ := newWriter(t)
	clk := w.clk.(*clock.Fake)
	ctx := context.Background()
	for i := 0; i < 500; i++ {
		if err := w.Aggregate(ctx, denied("203.0.113.9")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Aggregate(ctx, denied("203.0.113.10")); err != nil {
		t.Fatal(err)
	}
	rows, _ := w.Rows(ctx, 0, 100)
	if len(rows) != 2 {
		t.Fatalf("%d rows for 501 refusals inside one window", len(rows))
	}
	// The window ends; the next refusal writes the summary and starts again.
	clk.Advance(DefaultAggregateWindow + time.Second)
	if err := w.Aggregate(ctx, denied("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	rows, _ = w.Rows(ctx, 0, 100)
	var summary *Row
	for i := range rows {
		if rows[i].Action == "request.denied.repeated" {
			summary = &rows[i]
		}
	}
	if summary == nil || summary.Detail["count"] != float64(499) || summary.Detail["source"] != "203.0.113.9" || summary.Outcome != OutcomeDenied {
		t.Fatalf("summary: %+v", summary)
	}
	// What is still pending is written on a flush, and nothing is lost or counted twice.
	for i := 0; i < 7; i++ {
		_ = w.Aggregate(ctx, denied("203.0.113.9"))
	}
	if err := w.Flush(ctx, true); err != nil {
		t.Fatal(err)
	}
	total := 0
	rows, _ = w.Rows(ctx, 0, 100)
	for _, r := range rows {
		switch r.Action {
		case "request.denied":
			total++
		case "request.denied.repeated":
			total += int(r.Detail["count"].(float64))
		}
	}
	if total != 509 {
		t.Errorf("rows account for %d refusals, want 509", total)
	}
	if v, err := w.Verify(ctx); err != nil || !v.OK {
		t.Errorf("chain: %+v %v", v, err)
	}
}

func TestAggregationMemoryIsBounded(t *testing.T) {
	t.Parallel()
	w, _ := newWriter(t)
	ctx := context.Background()
	for i := 0; i < maxAggregates+500; i++ {
		_ = w.Aggregate(ctx, denied(time.Duration(i).String()))
	}
	if n := len(w.agg.entries); n > maxAggregates+1 {
		t.Errorf("%d entries", n)
	}
}

// Finding 9 of the second review: once the table is full, refusals from many
// sources share one entry. Its summary must not name the first source for all of
// them, and the user names that were tried after the first one are recorded.
func TestOverflowSummaryNamesNoSingleSourceAndKeepsUserNames(t *testing.T) {
	t.Parallel()
	w, _ := newWriter(t)
	clk := w.clk.(*clock.Fake)
	ctx := context.Background()
	signIn := func(source, user string) Event {
		return Event{Actor: "anonymous", Action: "session.sign_in", Outcome: OutcomeDenied, Detail: map[string]any{"source": source, "username": user}}
	}
	for i := 0; i < maxAggregates; i++ {
		_ = w.Aggregate(ctx, signIn(time.Duration(i).String(), "filler"))
	}
	for i, u := range []string{"alice", "bob", "carol"} {
		if err := w.Aggregate(ctx, signIn("198.51.100."+time.Duration(i+1).String(), u)); err != nil {
			t.Fatal(err)
		}
	}
	clk.Advance(DefaultAggregateWindow + time.Second)
	if err := w.Flush(ctx, false); err != nil {
		t.Fatal(err)
	}
	var rows []Row
	for after := int64(0); ; {
		page, err := w.Rows(ctx, after, 1000)
		if err != nil || len(page) == 0 {
			break
		}
		rows = append(rows, page...)
		after = page[len(page)-1].Seq
	}
	found := false
	for _, r := range rows {
		if r.Action != "session.sign_in.repeated" || r.Detail["count"] != float64(2) {
			continue
		}
		found = true
		if r.Detail["source"] != "other sources" {
			t.Errorf("the summary of refusals from several sources names %v", r.Detail["source"])
		}
		names, _ := r.Detail["usernames"].([]any)
		if len(names) != 3 || names[1] != "bob" || names[2] != "carol" {
			t.Errorf("user names: %v", r.Detail["usernames"])
		}
	}
	if !found {
		t.Error("no summary row for the shared entry")
	}
}
