package authn

import (
	"context"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitSAMLReadCorrelation(t *testing.T) {
	for _, mode := range []string{"duplicate", "generation order", "tenant order", "other user", "interrupted", "reused", "two current", "blocked and complete", "blocked and partial"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := newSAMLReadFixture(t)
			a, b := f.event(splitFirst, 10), f.event(splitSecond, 1)
			switch mode {
			case "duplicate":
				b = f.event(splitFirst, 10)
			case "generation order":
				b = f.event(splitFirst, 2)
			case "tenant order":
				a, b = b, a
			case "other user":
				b.ObjectID = store.NewID("usr")
			case "two current":
				a.Detail["reason"] = "reconcile"
				b = f.event(splitFirst, 12)
				b.Detail["reason"] = "reconcile"
			case "blocked and complete":
				a.Detail["reason"], b.Detail["reason"] = "account_blocked", "reconcile"
			case "blocked and partial":
				a.Detail["reason"], b.Detail["reason"] = "account_blocked", "incomplete"
			}
			f.append(t, a)
			switch mode {
			case "interrupted":
				f.append(t, audit.Event{Actor: "system", Action: "fixture.gap"})
			case "reused":
				middle := f.event(splitMissing, 1)
				middle.Detail["correlationId"] = store.NewID("pair")
				f.append(t, middle)
			case "two current":
				f.append(t, f.event(splitFirst, 11))
			}
			f.append(t, b)
			h := f.head(t)
			accessOK(t, audit.CheckSnapshot(ctx, f.tx, h.Seq, h.Hash))
			requireSAMLReadConflict(t, ctx, f.tx, f.platform, h)
		})
	}
}

func TestSplitSAMLReadBinding(t *testing.T) {
	ctx := t.Context()
	f := newSAMLReadFixture(t)
	f.append(t, f.event(splitFirst, 1))
	h := f.head(t)
	for _, bad := range []audit.Head{
		{}, {Seq: h.Seq, Hash: h.Hash, Rows: h.Rows + 1}, {Seq: h.Seq, Hash: audit.GenesisHash, Rows: h.Rows},
		{Seq: h.Seq + 1, Hash: h.Hash, Rows: h.Rows + 1},
	} {
		requireSAMLReadConflict(t, ctx, f.tx, f.platform, bad)
	}
	requireSAMLReadConflict(t, ctx, f.tx, store.NewID("inst"), h)
	requireSAMLReadConflict(t, ctx, nil, f.platform, h)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	requireSAMLReadConflict(t, cancelled, f.tx, f.platform, h)
	for _, stmt := range []string{
		`UPDATE database_role SET preparing=1`,
		`CREATE TEMP TABLE audit_log AS SELECT * FROM main.audit_log`,
		`PRAGMA defer_foreign_keys=ON`,
		`PRAGMA ignore_check_constraints=ON`,
	} {
		_, err := f.tx.ExecContext(ctx, `SAVEPOINT invalid_platform`)
		accessOK(t, err)
		_, err = f.tx.ExecContext(ctx, stmt)
		accessOK(t, err)
		requireSAMLReadConflict(t, ctx, f.tx, f.platform, h)
		_, err = f.tx.ExecContext(ctx, `ROLLBACK TO invalid_platform; RELEASE invalid_platform; PRAGMA defer_foreign_keys=OFF; PRAGMA ignore_check_constraints=OFF`)
		accessOK(t, err)
	}
	if got, err := ReadSAMLRevocationIntentsTx(ctx, f.tx, f.platform, h); err != nil || len(got) != 1 {
		t.Fatal("valid reference failed after fixture reset")
	}
	accessOK(t, f.tx.Rollback())
	requireSAMLReadConflict(t, ctx, f.tx, f.platform, h)
}

func TestSplitSAMLReadChain(t *testing.T) {
	for _, mode := range []string{"sequence gap", "bad link", "wrong hash", "blob action", "blob detail"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := newSAMLReadFixture(t)
			f.append(t, f.event(splitFirst, 1))
			// Build a second synthetic row with the real writer in a separate
			// transaction, then append only the malformed variant to this one.
			other := newSAMLReadFixture(t)
			other.append(t, f.event(splitFirst, 1))
			other.append(t, f.event(splitSecond, 1))
			var seq, ts int64
			var action, detail, prev, hash string
			accessOK(t, other.tx.QueryRowContext(ctx, `SELECT seq,ts_ms,action,detail,prev_hash,hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &ts, &action, &detail, &prev, &hash))
			if prev != f.head(t).Hash {
				t.Fatal("synthetic chains do not share the initial row")
			}
			var rawAction, rawDetail any = action, detail
			switch mode {
			case "sequence gap":
				seq++
			case "bad link":
				prev = audit.GenesisHash
			case "wrong hash":
				hash = audit.GenesisHash
			case "blob action":
				rawAction = []byte(action)
			case "blob detail":
				rawDetail = []byte(detail)
			}
			_, err := f.tx.ExecContext(ctx, `INSERT INTO audit_log(seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
				VALUES(?,?,'system',?,'user',?,'intended',?,?,?)`, seq, ts, rawAction, f.user, rawDetail, prev, hash)
			accessOK(t, err)
			h := f.head(t)
			if mode == "blob action" || mode == "blob detail" {
				accessOK(t, audit.CheckSnapshot(ctx, f.tx, h.Seq, h.Hash))
			}
			// Even a self-consistent claimed length cannot mask a sequence gap.
			h.Rows = int(h.Seq)
			requireSAMLReadConflict(t, ctx, f.tx, f.platform, h)
		})
	}
}
