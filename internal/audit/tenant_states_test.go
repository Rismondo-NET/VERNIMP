package audit

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func stateEvent(action string, generation int) Event {
	return Event{Actor: "operator-a", Action: action, ObjectType: "tenant", ObjectID: "cell-a", Outcome: OutcomeOK,
		Detail: map[string]any{"correlationId": store.NewID("pair"), "generation": generation}}
}

func appendStateFixtures(t *testing.T, w *Writer, events ...Event) {
	t.Helper()
	for _, e := range events {
		if err := w.Append(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReplayTenantStatesOnReopen(t *testing.T) {
	t.Parallel()
	platform, db := newWriter(t)
	cell, local := newWriter(t)
	ctx := WithActingTeam(t.Context(), "team-elsewhere")
	first := stateEvent("tenant.suspended", 2)
	second := stateEvent("tenant.reactivated", 2)
	second.Actor = "operator-b"
	second.Detail["platformOnly"] = "not forwarded"
	third := stateEvent("tenant.suspended", 2)
	other := stateEvent("tenant.suspended", 2)
	other.ObjectID = "cell-b"
	wrongType := stateEvent("tenant.suspended", 2)
	wrongType.ObjectType = "other"
	denied := stateEvent("tenant.suspended", 2)
	denied.Outcome = OutcomeDenied
	failed := stateEvent("tenant.reactivated", 2)
	failed.Outcome = OutcomeFailed
	old := stateEvent("tenant.suspended", 1)
	old.Detail["correlationId"] = first.Detail["correlationId"]
	appendStateFixtures(t, platform, old, other, first, denied, wrongType, second, failed,
		stateEvent("tenant.created", 2), third, stateEvent("tenant.reactivated", 3))
	appendStateFixtures(t, cell, old)
	before, err := platform.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cell.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cell.ReplayTenantStates(ctx, db.SQL(), "cell-a", 2); err != nil {
		t.Fatal(err)
	}
	head, err := cell.Head(ctx)
	if err != nil || head.Rows != 4 {
		t.Fatalf("after replay: %+v, %v", head, err)
	}
	if err := local.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(ctx, local.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	cell = New(reopened, cell.clk)
	if got, err := cell.Head(ctx); err != nil || got != head {
		t.Fatalf("reopened chain: %+v, %v", got, err)
	}
	if err := cell.ReplayTenantStates(ctx, db.SQL(), "cell-a", 2); err != nil {
		t.Fatal(err)
	}
	if got, err := cell.Head(ctx); err != nil || got != head {
		t.Fatalf("repeat changed head: %+v, %v", got, err)
	}
	if got, err := platform.Head(ctx); err != nil || got != before {
		t.Fatalf("platform changed: %+v, %v", got, err)
	}
	rows, err := cell.Rows(ctx, 1, 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("receipts: %d, %v", len(rows), err)
	}
	for i, want := range []Event{first, second, third} {
		got := rows[i]
		if got.Actor != want.Actor || got.Action != want.Action || got.ObjectType != "tenant" || got.ObjectID != "cell-a" || got.Outcome != OutcomeOK ||
			len(got.Detail) != 2 || got.Detail["correlationId"] != want.Detail["correlationId"] || got.Detail["generation"] != float64(2) {
			t.Fatalf("wrong receipt at index %d", i)
		}
	}
}

func TestReplayTenantStatesRollsBackAndResumesAfterPrefix(t *testing.T) {
	t.Parallel()
	platform, db := newWriter(t)
	cell, _ := newWriter(t)
	ctx := t.Context()
	first := stateEvent("tenant.suspended", 1)
	appendStateFixtures(t, platform, first, stateEvent("tenant.reactivated", 1), stateEvent("tenant.suspended", 1))
	appendStateFixtures(t, cell, first)
	before, err := cell.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckTenantStateReceipts(ctx, db.SQL(), cell.db.SQL(), "cell-a", 1); err != nil {
		t.Fatal(err)
	}
	if got, err := cell.Head(ctx); err != nil || got != before {
		t.Fatal("preflight appended a missing receipt")
	}
	failure := errors.New("fixture observer failed")
	fail := true
	cell.Observe(func(_ context.Context, _ *sql.Tx, e Event, _ time.Time) error {
		if fail && e.Action == "tenant.suspended" {
			return failure
		}
		return nil
	})
	if err := cell.ReplayTenantStates(ctx, db.SQL(), "cell-a", 1); !errors.Is(err, failure) {
		t.Fatalf("observer error: %v", err)
	}
	if got, err := cell.Head(ctx); err != nil || got != before {
		t.Fatalf("partial replay: %+v, %v", got, err)
	}
	fail = false
	if err := cell.ReplayTenantStates(ctx, db.SQL(), "cell-a", 1); err != nil {
		t.Fatal(err)
	}
	if got, err := cell.Head(ctx); err != nil || got.Rows != 3 {
		t.Fatalf("retry: %+v, %v", got, err)
	}
}

func TestReplayTenantStatesRejectsAmbiguousHistory(t *testing.T) {
	t.Parallel()
	first := stateEvent("tenant.suspended", 1)
	second := stateEvent("tenant.reactivated", 1)
	badID := stateEvent("tenant.reactivated", 1)
	badID.Detail["correlationId"] = "not-a-pair"
	badGeneration := stateEvent("tenant.reactivated", 1)
	badGeneration.Detail["generation"] = "1"
	for _, tc := range []struct {
		name     string
		last     Event
		receipts []Event
	}{
		{"invalid correlation", badID, nil},
		{"invalid generation", badGeneration, nil},
		{"duplicate correlation", first, nil},
		{"missing first receipt", second, []Event{second}},
		{"extra receipt", second, []Event{first, second, stateEvent("tenant.suspended", 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platform, db := newWriter(t)
			cell, _ := newWriter(t)
			appendStateFixtures(t, platform, first, tc.last)
			appendStateFixtures(t, cell, tc.receipts...)
			if err := CheckTenantStateReceipts(t.Context(), db.SQL(), cell.db.SQL(), "cell-a", 1); err == nil {
				t.Fatal("ambiguous history passed preflight")
			}
			if err := cell.ReplayTenantStates(t.Context(), db.SQL(), "cell-a", 1); err == nil {
				t.Fatal("ambiguous history accepted")
			}
			if got, err := cell.Head(t.Context()); err != nil || got.Rows != len(tc.receipts) {
				t.Fatalf("unexpected receipt: %+v, %v", got, err)
			}
		})
	}
}
