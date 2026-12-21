package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func publishedForFlip(t *testing.T, f fixture) (CombinedReceiptOptions, CheckCombinedOptions, CombinedEvidence) {
	t.Helper()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	expected, err := ReadCombinedEvidence(f.ctx, tx, opt)
	must(t, err)
	must(t, tx.Rollback())
	return opt, CheckCombinedOptions{InstanceID: f.id, ServerVersion: opt.Expected.ServerVersion, Out: opt.Out,
		ChainHead: opt.Expected.ChainHead, Record: r, ArchiveSHA256: sum}, expected
}

func backupFlipEvent(t *testing.T, aud *audit.Writer, b CombinedReceiptBinding) audit.Event {
	t.Helper()
	head, err := aud.Head(t.Context())
	must(t, err)
	return audit.Event{Actor: "system:migration", Action: "migration.flipped", ObjectType: "split_attempt", ObjectID: b.AttemptID,
		Detail: map[string]any{"version": 1, "plan_sha256": digest([]byte("synthetic plan")), "backup_seq": head.Seq, "backup_hash": head.Hash}}
}

// Only model the role, identity and journal transition observed by backup.
// Authorization, rewrapping and the full cell inventory are separate app checks.
func backupFlipCell(t *testing.T, db *store.DB, b CombinedReceiptBinding) {
	t.Helper()
	_, err := db.SQL().ExecContext(t.Context(), `UPDATE main.instance SET instance_id=? WHERE id=1`, store.NewID("inst"))
	must(t, err)
	must(t, store.SetDatabaseRole(t.Context(), db.SQL(), store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: b.TenantID, PlatformInstanceID: b.InstanceID}))
}

func afterFlipReader(t *testing.T, f fixture) (*sql.Tx, CombinedReceiptOptions, CombinedEvidence) {
	t.Helper()
	opt, _, expected := publishedForFlip(t, f)
	backupFlipCell(t, f.db, opt.Expected)
	must(t, f.aud.Append(f.ctx, backupFlipEvent(t, f.aud, opt.Expected)))
	return combinedReadTx(t, f.dbPath), opt, expected
}

func TestCheckCombinedAfterFlipPinned(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, pub, expected := publishedForFlip(t, f)
	files := setFiles(t, opt.Out)
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, combinedReadTx(t, f.dbPath), opt, expected))
	backupFlipCell(t, f.db, opt.Expected)
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, combinedReadTx(t, f.dbPath), opt, expected))
	must(t, f.aud.Append(f.ctx, backupFlipEvent(t, f.aud, opt.Expected)))
	before, err := f.aud.Head(f.ctx)
	must(t, err)
	writable, err := f.db.SQL().BeginTx(f.ctx, nil)
	must(t, err)
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, writable, opt, expected))
	// A shadow that returns all the right rows still invalidates the reader.
	_, err = writable.ExecContext(f.ctx, `CREATE TEMP VIEW audit_log AS SELECT * FROM main.audit_log; PRAGMA query_only=ON`)
	must(t, err)
	var readOnly int
	must(t, writable.QueryRowContext(f.ctx, `PRAGMA query_only`).Scan(&readOnly))
	if readOnly != 1 {
		t.Fatal("fixture is not query-only")
	}
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, writable, opt, expected))
	_, err = writable.ExecContext(f.ctx, `PRAGMA query_only=OFF`)
	must(t, err)
	must(t, writable.Rollback())
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, nil, opt, expected))
	tx := combinedReadTx(t, f.dbPath)
	must(t, VerifyCurrentSchema(f.ctx, tx))
	rejectCheckCombined(t, tx, pub)
	refuseReceipt(t, CheckCombinedReceipt(f.ctx, tx, opt))
	rejectCombinedEvidence(t, f.ctx, tx, opt)
	rehearsed := false
	opt.Clock = &combinedReceiptClock{Clock: f.clk, once: func() { rehearsed = true }}
	must(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
	after, err := f.aud.Head(f.ctx)
	must(t, err)
	var changes int
	must(t, tx.QueryRowContext(f.ctx, `SELECT total_changes()`).Scan(&changes))
	if !rehearsed || before != after || changes != 0 {
		t.Fatal("missing rehearsal or changed tenant")
	}
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system:migration", Action: "migration.completed"}))
	must(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, combinedReadTx(t, f.dbPath), opt, expected))
	// Losing the borrowed transaction during rehearsal cannot yield success.
	hook := &combinedReceiptClock{Clock: f.clk, once: func() { must(t, tx.Rollback()) }}
	opt.Clock = hook
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
	if hook.once != nil {
		t.Fatal("reader was not closed during rehearsal")
	}
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
	if !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("modified the original publication")
	}
}

func TestCheckCombinedAfterFlipHistory(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	// Branch the synthetic history at H. Append each alternative with the
	// actual audit writer so even the negative cases have intact chains.
	base := filepath.Join(t.TempDir(), "at-h.db")
	_, err := f.db.SQL().ExecContext(f.ctx, `VACUUM INTO ?`, base)
	must(t, err)
	raw, err := os.ReadFile(base)
	must(t, err)
	opt, pub, expected := publishedForFlip(t, f)
	for _, mode := range []string{"exact", "intent digest", "created detail", "reversed", "intervening", "no outcome",
		"abort", "actor", "kind", "attempt", "failed", "wrong B", "wrong sequence", "no plan", "extra detail", "later",
		"combined", "platform", "wrong tenant", "wrong installation", "old instance", "quarantine"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), "cell.db")
			must(t, os.WriteFile(path, raw, 0600))
			db, err := store.OpenExisting(ctx, path)
			must(t, err)
			defer db.Close()
			aud := audit.New(db, f.clk)
			intent, created := pub.event(combinedIntent), pub.event(combinedCreated)
			foreign := audit.Event{Actor: "system", Action: "fixture.other"}
			switch mode {
			case "intent digest":
				intent.Detail["archive_sha256"] = digest(nil)
			case "created detail":
				created.Detail["unexpected"] = true
			case "reversed":
				intent, created = created, intent
			}
			must(t, aud.Append(ctx, intent))
			if mode == "intervening" {
				must(t, aud.Append(ctx, foreign))
			}
			if mode != "no outcome" {
				must(t, aud.Append(ctx, created))
			}
			b := opt.Expected
			switch mode {
			case "wrong tenant":
				b.TenantID = store.NewID("tenant")
			case "wrong installation":
				b.InstanceID = store.NewID("inst")
			}
			switch mode {
			case "combined":
				// Leave the unlinked original role in place with a spurious F.
			case "platform":
				must(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
			default:
				backupFlipCell(t, db, b)
			}
			flip := backupFlipEvent(t, aud, opt.Expected)
			switch mode {
			case "abort":
				flip.Action = "migration.aborted"
			case "actor":
				flip.Actor = "system"
			case "kind":
				flip.ObjectType = "instance"
			case "attempt":
				flip.ObjectID = store.NewID("split")
			case "failed":
				flip.Outcome = audit.OutcomeFailed
			case "wrong B":
				flip.Detail["backup_hash"] = b.ChainHead.Hash
			case "wrong sequence":
				flip.Detail["backup_seq"] = b.ChainHead.Seq
			case "no plan":
				delete(flip.Detail, "plan_sha256")
			case "extra detail":
				flip.Detail["other"] = 1
			case "old instance":
				_, err = db.SQL().ExecContext(ctx, `UPDATE main.instance SET instance_id=? WHERE id=1`, b.InstanceID)
				must(t, err)
			case "quarantine":
				_, err = store.RaiseAlert(ctx, db.SQL(), "system", restoreID, ConditionRestored, "synthetic restore", f.clk.Now())
				must(t, err)
			}
			must(t, aud.Append(ctx, flip))
			if mode == "later" {
				must(t, aud.Append(ctx, foreign))
			}
			tx := combinedReadTx(t, path)
			must(t, audit.CheckSnapshot(ctx, tx, pub.ChainHead.Seq, pub.ChainHead.Hash))
			err = CheckCombinedAfterFlip(ctx, tx, opt, expected)
			if mode == "exact" {
				must(t, err)
			} else {
				refuseReceipt(t, err)
			}
			if mode == "combined" {
				rejectCheckCombined(t, tx, pub)
				refuseReceipt(t, CheckCombinedReceipt(ctx, tx, opt))
			}
		})
	}
}

func TestCheckCombinedAfterFlipIndependentEvidence(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	tx, opt, expected := afterFlipReader(t, f)
	files := setFiles(t, opt.Out)
	archive, err := os.ReadFile(expected.ArchivePath)
	must(t, err)
	receipt, err := os.ReadFile(filepath.Join(opt.Out, combinedReceiptFile))
	must(t, err)
	for name, change := range map[string]func(*CombinedEvidence){
		"missing":    func(e *CombinedEvidence) { *e = CombinedEvidence{} },
		"basename":   func(e *CombinedEvidence) { e.ArchivePath = filepath.Base(e.ArchivePath) },
		"other path": func(e *CombinedEvidence) { e.ArchivePath += ".other" },
		"unclean": func(e *CombinedEvidence) {
			e.ArchivePath = opt.Out + string(os.PathSeparator) + "." + string(os.PathSeparator) + filepath.Base(e.ArchivePath)
		},
		"receipt":      func(e *CombinedEvidence) { e.ReceiptSHA256[0] ^= 1 },
		"archive":      func(e *CombinedEvidence) { e.ArchiveSHA256[0] ^= 1 },
		"receipt body": func(e *CombinedEvidence) { e.ReceiptSHA256 = sha256.Sum256(receipt[:len(receipt)-sha256.Size]) },
		"archive body": func(e *CombinedEvidence) { e.ArchiveSHA256 = sha256.Sum256(archive[:len(archive)-2*sha256.Size]) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := expected
			change(&bad)
			refuseReceipt(t, CheckCombinedAfterFlip(t.Context(), tx, opt, bad))
		})
	}
	for _, change := range []func(*CombinedReceiptOptions){
		func(o *CombinedReceiptOptions) { o.Expected.AttemptID = store.NewID("split") },
		func(o *CombinedReceiptOptions) { o.Expected.AdminID = store.NewID("usr") },
		func(o *CombinedReceiptOptions) { o.Expected.TenantName += " other" },
		func(o *CombinedReceiptOptions) { o.Expected.ChainHead.Hash = digest(nil) },
		func(o *CombinedReceiptOptions) { o.Expected.ServerVersion = "other" },
		func(o *CombinedReceiptOptions) { o.Installation = nil },
		func(o *CombinedReceiptOptions) { o.Clock = nil },
	} {
		bad := opt
		change(&bad)
		refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, tx, bad, expected))
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if CheckCombinedAfterFlip(ctx, tx, opt, expected) != context.Canceled || !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("lost cancellation or changed publication")
	}
}
