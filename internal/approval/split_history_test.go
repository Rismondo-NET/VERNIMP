package approval

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func verifySplitHistory(t *testing.T, tx *sql.Tx, spent SpentSplit, at int64, want error) {
	t.Helper()
	changes := func() int64 {
		var n int64
		if tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n) != nil {
			t.Fatal("could not read change count")
		}
		return n
	}
	before := changes()
	if err := CheckSplitHistory(t.Context(), tx, spent, at); err != want {
		t.Fatalf("history check: got %v, want %v", err, want)
	}
	if changes() != before {
		t.Fatal("history check changed the database")
	}
}

func TestCheckSplitHistoryAfterAppend(t *testing.T) {
	f := newSplitIssue(t)
	ctx := t.Context()
	at := store.Ms(f.proof.At)
	var spent SpentSplit
	// Exercise the real issuer exactly once in this private fixture. Keep the
	// confirmation time independently, before any audit rows are produced.
	if err := f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		spent, err = f.service.CreateAndSpendSplitTx(f.bind(t, tx), tx, f.p.AdminID, f.p)
		if err != nil {
			return err
		}
		return f.service.Audit.AppendTx(ctx, tx, audit.Event{Actor: spent.Actor, Action: "migration.authorized",
			ObjectType: "split_attempt", ObjectID: spent.AttemptID, Detail: map[string]any{
				"approval_id": f.p.ApprovalID, "plan_sha256": spent.Digest, "source_seq": f.p.H0.Seq, "source_hash": f.p.H0.Hash}})
	}); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(24 * time.Hour)
	if err := f.service.Audit.Append(ctx, audit.Event{Actor: "fixture", Action: "fixture.later"}); err != nil {
		t.Fatal(err)
	}
	head, err := f.service.Audit.Head(ctx)
	if err != nil || head.Seq != f.p.H0.Seq+4 {
		t.Fatal("missing synthetic suffix")
	}
	reader, err := store.OpenReadOnly(ctx, f.service.DB.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	tx := spentTx(t, reader)
	var ro int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&ro) != nil || ro != 1 {
		t.Fatal("expected fresh read-only snapshot")
	}
	verifySplitHistory(t, tx, spent, at, nil)
	verifySplitHistory(t, tx, spent, at-1, ErrInvalid) // plausible but not the bound millisecond
	verifySplitHistory(t, tx, spent, 0, ErrInvalid)
	other := spent
	other.Plan.TenantName += " 2"
	verifySplitHistory(t, tx, other, at, ErrInvalid)
	verifySplitHistory(t, tx, spent, at, nil)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSplitHistory(cancelled, tx, spent, at) != ErrInvalid || CheckSplitHistory(ctx, nil, spent, at) != ErrInvalid {
		t.Fatal("accepted cancelled or absent transaction")
	}
	if tx.Rollback() != nil || CheckSplitHistory(ctx, tx, spent, at) != ErrInvalid {
		t.Fatal("history check ended transaction or accepted closed snapshot")
	}
	if after, err := f.service.Audit.Head(ctx); err != nil || after != head || f.calls != 1 {
		t.Fatal("journal changed or confirmation repeated")
	}
}

// Build independent synthetic events before appending them. Even the wrong
// details below have valid chain hashes; no audit row is ever rewritten.
func splitHistoryEvents(e SpentSplit, at int64) (audit.Event, audit.Event) {
	created := audit.Event{Actor: e.Actor, Action: "approval.created", ObjectType: "approval", ObjectID: e.Plan.ApprovalID,
		Detail: map[string]any{"kind": "single_use", "action": "activate_tenant_separation", "objects": spentTestRefs(e),
			"certificate": "", "bindings": nil, "actions": nil, "expires_ms": e.ExpiresMS, "reason": splitApprovalReason,
			"authentication": "password", "authenticated_ms": at, "authentication_reused": false}}
	used := audit.Event{Actor: e.Actor, Action: "approval.used", ObjectType: "approval", ObjectID: e.Plan.ApprovalID,
		Detail: map[string]any{"kind": "single_use", "action": "activate_tenant_separation", "named": spentTestRefs(e),
			"used_by": e.AttemptID, "plan_sha256": e.Digest}}
	return created, used
}

func historyExpectation(t *testing.T, f *splitIssueFixture, h audit.Head) SpentSplit {
	t.Helper()
	p := f.p
	p.H0 = h
	p.DeadlineMS = 200000
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return SpentSplit{Plan: p, Actor: p.AdminID, AttemptID: p.AttemptID, Digest: d,
		CreatedMS: 120000, UsedMS: 121000, ExpiresMS: 180000}
}

func appendHistoryEvent(t *testing.T, tx *sql.Tx, db *store.DB, ms int64, e audit.Event) {
	t.Helper()
	if err := audit.New(db, clock.NewFake(store.T(ms))).AppendTx(t.Context(), tx, e); err != nil {
		t.Fatal("could not append synthetic event")
	}
}

func TestCheckSplitHistoryExactDetails(t *testing.T) {
	f := newSplitIssue(t)
	e := historyExpectation(t, f, f.p.H0)
	const at = 110000
	for name, mutate := range map[string]func(*audit.Event, *audit.Event){
		"creator":               func(c, u *audit.Event) { c.Actor = store.NewID("usr") },
		"spender":               func(c, u *audit.Event) { u.Actor = store.NewID("usr") },
		"outcome":               func(c, u *audit.Event) { u.Outcome = audit.OutcomeDenied },
		"object":                func(c, u *audit.Event) { c.ObjectID = store.NewID("apv") },
		"object type":           func(c, u *audit.Event) { u.ObjectType = "split_attempt" },
		"action":                func(c, u *audit.Event) { c.Detail["action"] = "retry" },
		"missing field":         func(c, u *audit.Event) { delete(c.Detail, "certificate") },
		"standing":              func(c, u *audit.Event) { c.Detail["kind"] = "standing" },
		"array instead of null": func(c, u *audit.Event) { c.Detail["bindings"] = []string{} },
		"wrong reason":          func(c, u *audit.Event) { c.Detail["reason"] = "other" },
		"expiry":                func(c, u *audit.Event) { c.Detail["expires_ms"] = e.ExpiresMS + 1 },
		"other method":          func(c, u *audit.Event) { c.Detail["authentication"] = "directory" },
		"reused":                func(c, u *audit.Event) { c.Detail["authentication_reused"] = true },
		"missing time":          func(c, u *audit.Event) { delete(c.Detail, "authenticated_ms") },
		"different time":        func(c, u *audit.Event) { c.Detail["authenticated_ms"] = at + 1 },
		"time as text":          func(c, u *audit.Event) { c.Detail["authenticated_ms"] = "110000" },
		"extra metadata":        func(c, u *audit.Event) { u.Detail["actingTeamId"] = "fixture" },
		"different attempt":     func(c, u *audit.Event) { u.Detail["used_by"] = store.NewID("split") },
		"different digest":      func(c, u *audit.Event) { u.Detail["plan_sha256"] = strings.Repeat("a", 64) },
		"missing reference":     func(c, u *audit.Event) { c.Detail["objects"] = spentTestRefs(e)[1:] },
		"duplicate reference":   func(c, u *audit.Event) { r := spentTestRefs(e); u.Detail["named"] = append(r, r[0]) },
		"different order":       func(c, u *audit.Event) { r := spentTestRefs(e); r[0], r[1] = r[1], r[0]; u.Detail["named"] = r },
		"other JSON key order": func(c, u *audit.Event) {
			type reverseRef struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			}
			var refs []reverseRef
			for _, r := range spentTestRefs(e) {
				refs = append(refs, reverseRef{r.ID, r.Type})
			}
			c.Detail["objects"] = refs
		},
	} {
		t.Run(name, func(t *testing.T) {
			tx := spentTx(t, f.service.DB)
			seedSpent(t, tx, e)
			c, u := splitHistoryEvents(e, at)
			mutate(&c, &u)
			appendHistoryEvent(t, tx, f.service.DB, e.CreatedMS, c)
			appendHistoryEvent(t, tx, f.service.DB, e.UsedMS, u)
			if audit.CheckSnapshot(t.Context(), tx, e.Plan.H0.Seq, e.Plan.H0.Hash) != nil || CheckSpentSplit(t.Context(), tx, e) != nil {
				t.Fatal("fixture must have valid chain and spent row")
			}
			verifySplitHistory(t, tx, e, at, ErrInvalid)
		})
	}
}

func TestCheckSplitHistoryPositionsAndAnchor(t *testing.T) {
	f := newSplitIssue(t)
	const at = 110000
	for _, name := range []string{"missing both", "missing use", "reversed", "gap", "correct pair later", "wrong H0", "shadow", "broken suffix", "missing row", "pair alone"} {
		t.Run(name, func(t *testing.T) {
			tx := spentTx(t, f.service.DB)
			h := f.p.H0
			if name == "wrong H0" {
				h.Hash = strings.Repeat("c", 64)
			}
			e := historyExpectation(t, f, h)
			if name != "missing row" {
				seedSpent(t, tx, e)
			}
			c, u := splitHistoryEvents(e, at)
			other := audit.Event{Actor: "fixture", Action: "fixture.extra"}
			events := []audit.Event{c, u}
			want := ErrInvalid
			switch name {
			case "missing both":
				events = nil
			case "missing use":
				events = events[:1]
			case "reversed":
				events = []audit.Event{u, c}
			case "gap":
				events = []audit.Event{c, other, u}
			case "correct pair later":
				events = []audit.Event{other, c, u}
			case "pair alone":
				want = nil
			}
			for _, event := range events {
				appendHistoryEvent(t, tx, f.service.DB, e.UsedMS, event)
			}
			if name == "broken suffix" {
				// Append a fresh synthetic row with an invalid link. Nothing is rewritten.
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO main.audit_log(ts_ms,actor,action,outcome,prev_hash,hash)
					VALUES(122000,'fixture','fixture.later','ok',?,?)`, audit.GenesisHash, audit.GenesisHash); err != nil {
					t.Fatal(err)
				}
			}
			if name == "shadow" {
				if _, err := tx.ExecContext(t.Context(), `CREATE TEMP VIEW AUDIT_LOG AS SELECT * FROM main.audit_log`); err != nil {
					t.Fatal(err)
				}
			}
			verifySplitHistory(t, tx, e, at, want)
		})
	}
}

func TestCheckSplitHistoryRecordedTimes(t *testing.T) {
	f := newSplitIssue(t)
	for _, tc := range []struct {
		name              string
		at, created, used int64
		want              error
	}{
		{"at preview and exactly two minutes", 1000, 120000, 121000, nil},
		{"at creation and last plan millisecond", 120000, 121000, 199999, nil},
		{"before preview", 999, 120000, 121000, ErrInvalid},
		{"after creation", 120001, 120000, 121000, ErrInvalid},
		{"stale at use", 1000, 120000, 121001, ErrInvalid},
		{"creation event too early", 110000, 119999, 121000, ErrInvalid},
		{"creation event too late", 110000, 121001, 121001, ErrInvalid},
		{"use event too early", 110000, 120000, 120999, ErrInvalid},
		{"use at deadline", 110000, 120000, 200000, ErrInvalid},
		{"wrong grant lifetime", 110000, 120000, 121000, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := spentTx(t, f.service.DB)
			e := historyExpectation(t, f, f.p.H0)
			if tc.name == "stale at use" {
				e.UsedMS++
			}
			if tc.name == "wrong grant lifetime" {
				e.ExpiresMS--
			}
			seedSpent(t, tx, e)
			c, u := splitHistoryEvents(e, tc.at)
			appendHistoryEvent(t, tx, f.service.DB, tc.created, c)
			appendHistoryEvent(t, tx, f.service.DB, tc.used, u)
			verifySplitHistory(t, tx, e, tc.at, tc.want)
		})
	}
}
