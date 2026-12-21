package authn

import (
	"database/sql"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitSAMLReceiptReadChain(t *testing.T) {
	for _, mode := range []string{"gap", "link", "hash", "blob action", "blob detail", "blob hash"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, _ := newSAMLReceipt(t)
			// Stage the candidate to obtain real audit bytes. Roll back and
			// append only the synthetic variant; never edit a committed row.
			tx, err := f.s.DB.SQL().BeginTx(ctx, nil)
			accessOK(t, err)
			defer tx.Rollback()
			accessOK(t, f.record(ctx, tx))
			var seq, ts int64
			var detail, prev, hash string
			accessOK(t, tx.QueryRowContext(ctx, `SELECT seq,ts_ms,detail,prev_hash,hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &ts, &detail, &prev, &hash))
			accessOK(t, tx.Rollback())
			var action, raw, digest any = SAMLRevocationReceiptAction, detail, hash
			switch mode {
			case "gap":
				seq++
			case "link":
				prev = audit.GenesisHash
			case "hash":
				digest = f.cell.Hash
			case "blob action":
				action = []byte(SAMLRevocationReceiptAction)
			case "blob detail":
				raw = []byte(detail)
			case "blob hash":
				digest = []byte(hash)
			}
			_, err = f.s.DB.SQL().ExecContext(ctx, `INSERT INTO audit_log(seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
				VALUES(?,?,'system',?,'user',?,'observed',?,?,?)`, seq, ts, action, f.prior.UserID, raw, prev, digest)
			accessOK(t, err)
			reader := samlReceiptSnapshot(t, f.s)
			h := (samlReadFixture{tx: reader}).head(t)
			if mode == "blob action" || mode == "blob detail" || mode == "blob hash" {
				accessOK(t, audit.CheckSnapshot(ctx, reader, h.Seq, h.Hash))
			}
			h.Rows = int(h.Seq)
			requireReceiptConflict(t, ctx, reader, f.prior.PlatformInstanceID, h)
		})
	}
}

func TestSplitSAMLReceiptReadAll(t *testing.T) {
	ctx := t.Context()
	f, earlier := newSAMLReceipt(t)
	id := f.prior.PlatformInstanceID
	// More than one maximum audit page of receipts for the same generation.
	// Append synthetic history directly through the audit writer to keep
	// fixture construction linear rather than reverifying every prefix.
	const count = 1001
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		for range count - 2 {
			accessOK(t, f.s.samlRevocationIntentsTx(ctx, tx, store.NewID("usr"), []samlAssignmentDelta{{Target: f.work.Target, Change: samlAccountBlocked}}))
		}
		h := (samlReadFixture{tx: tx}).head(t)
		items, err := ReadSAMLRevocationIntentsTx(ctx, tx, id, h)
		accessOK(t, err)
		if len(items) != count {
			t.Fatal("missing synthetic history")
		}
		for _, i := range items {
			accessOK(t, f.s.Audit.AppendTx(ctx, tx, samlReceiptEvent(i, f.prior.CellInstanceID, f.cell)))
		}
		return nil
	}))
	h, work := samlReceiptWork(t, f.s, id)
	tx := samlReceiptSnapshot(t, f.s)
	got, err := ReadSAMLRevocationReceiptsTx(ctx, tx, id, h)
	accessOK(t, err)
	if len(got) != count || len(work) != count {
		t.Fatal("paged receipt history")
	}
	for n, r := range got {
		if r.Work != work[n] || !r.Observed || r.Seq != h.Seq-count+1+int64(n) || r.CellHead != f.cell {
			t.Fatal("misplaced or missing receipt")
		}
	}
	accessOK(t, tx.Rollback())
	accessOK(t, f.s.Audit.Append(ctx, samlReceiptEvent(earlier, f.prior.CellInstanceID, f.cell)))
	end, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	requireReceiptConflict(t, ctx, samlReceiptSnapshot(t, f.s), id, end)
}
