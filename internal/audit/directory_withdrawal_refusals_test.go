package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCheckDirectoryWithdrawalTxSemantics(t *testing.T) {
	for _, key := range []string{"groups_removed", "tokens_revoked", "singles_revoked"} {
		t.Run(key, func(t *testing.T) {
			w, o := withdrawalFixture(t)
			e := withdrawalEvent(o)
			e.Detail["disabled"], e.Detail[key] = false, 1
			appendStateFixtures(t, w, e)
			checkWithdrawalReceipt(t, withdrawalReader(t, w), withdrawalHead(t, w), o, nil)
		})
	}
	for name, change := range map[string]func(*Event){
		"wrong-actor":       func(e *Event) { e.Actor = "system" },
		"wrong-action":      func(e *Event) { e.Action = "fixture.other" },
		"wrong-type":        func(e *Event) { e.ObjectType = "team" },
		"failed":            func(e *Event) { e.Outcome = OutcomeFailed },
		"no-change":         func(e *Event) { e.Detail["disabled"] = false },
		"acting-team":       func(e *Event) { e.Detail["actingTeamId"] = "fixture" },
		"missing-zero":      func(e *Event) { delete(e.Detail, "groups_removed") },
		"null":              func(e *Event) { e.Detail["tokens_revoked"] = nil },
		"disabled-number":   func(e *Event) { e.Detail["disabled"] = 1 },
		"negative-group":    func(e *Event) { e.Detail["groups_removed"] = -1 },
		"negative-token":    func(e *Event) { e.Detail["tokens_revoked"] = -1 },
		"negative-single":   func(e *Event) { e.Detail["singles_revoked"] = -1 },
		"negative-standing": func(e *Event) { e.Detail["standing_retained"] = -1 },
		"oversize":          func(e *Event) { e.Detail["extra"] = strings.Repeat("x", 512) },
	} {
		t.Run(name, func(t *testing.T) {
			w, o := withdrawalFixture(t)
			e := withdrawalEvent(o)
			change(&e)
			appendStateFixtures(t, w, e)
			// The chain is valid; the event does not satisfy the writer contract.
			checkWithdrawalReceipt(t, withdrawalReader(t, w), withdrawalHead(t, w), o, store.ErrConflict)
		})
	}
}

func TestCheckDirectoryWithdrawalTxAmbiguous(t *testing.T) {
	for _, key := range []string{"duplicate", "correlation", "sequence", "hash"} {
		t.Run(key, func(t *testing.T) {
			w, o := withdrawalFixture(t)
			other := o
			if key != "duplicate" {
				other.UserID, other.Generation = store.NewID("usr"), 1
				if key != "correlation" {
					other.CorrelationID = store.NewID("pair")
				}
				if key != "sequence" {
					other.PlatformSeq = 7
				}
				if key != "hash" {
					other.PlatformHash = strings.Repeat("f", 64)
				}
			}
			appendStateFixtures(t, w, withdrawalEvent(o), withdrawalEvent(other))
			h, tx := withdrawalHead(t, w), withdrawalReader(t, w)
			checkWithdrawalReceipt(t, tx, h, o, store.ErrConflict)
			checkWithdrawalReceipt(t, tx, h, other, store.ErrConflict)
		})
	}
}

func TestCheckDirectoryWithdrawalTxCanonical(t *testing.T) {
	_, o := withdrawalFixture(t)
	detail, err := json.Marshal(withdrawalEvent(o).Detail)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(detail)
	if got, ok := parseDirectoryWithdrawal(o.UserID, raw); !ok || got != o {
		t.Fatal("canonical detail rejected")
	}
	for _, bad := range []string{
		raw + raw, raw + " ", raw[:len(raw)-1], strings.Repeat(" ", 513) + raw,
		strings.Replace(raw, `"disabled":true`, `"disabled":false,"disabled":true`, 1),
		strings.Replace(raw, `"generation":3`, `"Generation":3`, 1),
		strings.Replace(raw, `"generation":3`, `"generation":3e0`, 1),
		strings.Replace(raw, `"groups_removed":0`, `"groups_removed":9223372036854775808`, 1),
		strings.Replace(raw, `pair_`, `\u0070air_`, 1),
	} {
		if got, ok := parseDirectoryWithdrawal(o.UserID, bad); ok || got != (DirectoryWithdrawalOrder{}) {
			t.Fatal("noncanonical detail accepted or returned partial data")
		}
	}
	for name, change := range map[string]func(*DirectoryWithdrawalOrder){
		"user":        func(p *DirectoryWithdrawalOrder) { p.UserID = "usr_short" },
		"generation":  func(p *DirectoryWithdrawalOrder) { p.Generation = 0 },
		"correlation": func(p *DirectoryWithdrawalOrder) { p.CorrelationID = store.NewID("usr") },
		"sequence":    func(p *DirectoryWithdrawalOrder) { p.PlatformSeq = 0 },
		"hash":        func(p *DirectoryWithdrawalOrder) { p.PlatformHash = strings.Repeat("F", 64) },
		"genesis":     func(p *DirectoryWithdrawalOrder) { p.PlatformHash = GenesisHash },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := o
			change(&wrong)
			encoded, err := json.Marshal(withdrawalEvent(wrong).Detail)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := parseDirectoryWithdrawal(wrong.UserID, string(encoded)); ok || wrong.valid() {
				t.Fatal("invalid order accepted")
			}
		})
	}
}

func TestCheckDirectoryWithdrawalTxReader(t *testing.T) {
	w, o := withdrawalFixture(t)
	appendStateFixtures(t, w, withdrawalEvent(o))
	h := withdrawalHead(t, w)
	for name, setup := range map[string]string{
		"query-only-off": `PRAGMA query_only=OFF`,
		"dirty":          `PRAGMA read_uncommitted=ON`,
		"ignored":        `PRAGMA ignore_check_constraints=ON`,
		"deferred":       `PRAGMA defer_foreign_keys=ON`,
		"temp":           `PRAGMA query_only=OFF; CREATE TEMP VIEW audit_log AS SELECT * FROM main.audit_log; PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := withdrawalReader(t, w)
			checkWithdrawalReceipt(t, tx, h, o, nil)
			if _, err := tx.ExecContext(t.Context(), setup); err != nil {
				t.Fatal(err)
			}
			checkWithdrawalReceipt(t, tx, h, o, store.ErrConflict)
		})
	}
	if _, err := w.db.SQL().ExecContext(t.Context(), `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`); err != nil {
		t.Fatal(err)
	}
	checkWithdrawalReceipt(t, withdrawalReader(t, w), h, o, store.ErrConflict)
}

func TestCheckDirectoryWithdrawalTxChain(t *testing.T) {
	for _, mode := range []string{"broken-prefix", "blob-detail", "blob-action", "timestamp"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			w, o := withdrawalFixture(t)
			e := withdrawalEvent(o)
			e.Outcome = OutcomeOK
			if mode == "broken-prefix" {
				e.Action = "fixture.prefix"
			}
			raw, err := json.Marshal(e.Detail)
			if err != nil {
				t.Fatal(err)
			}
			var action, detail any = e.Action, string(raw)
			at := int64(10)
			switch mode {
			case "blob-detail":
				detail = raw
			case "blob-action":
				action = []byte(e.Action)
			case "timestamp":
				at = 0
			}
			hash := rowHash(GenesisHash, at, e, string(raw))
			if mode == "broken-prefix" {
				hash = strings.Repeat("f", 64)
			}
			// Append one synthetic fixture row only; never rewrite audit history.
			_, err = w.db.SQL().ExecContext(ctx, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
				VALUES(?,?,?,?,?,?,?,?,?)`, at, e.Actor, action, e.ObjectType, e.ObjectID, e.Outcome, detail, GenesisHash, hash)
			if err != nil {
				t.Fatal(err)
			}
			var h Head
			if mode == "broken-prefix" {
				appendStateFixtures(t, w, withdrawalEvent(o))
				v, err := w.Verify(ctx)
				if err != nil || v.OK || v.BrokenAt != 1 {
					t.Fatal("expected broken synthetic prefix")
				}
				if err := w.db.SQL().QueryRowContext(ctx, `SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash); err != nil {
					t.Fatal(err)
				}
				h.Rows = 2
			} else {
				h = withdrawalHead(t, w)
			}
			checkWithdrawalReceipt(t, withdrawalReader(t, w), h, o, store.ErrConflict)
		})
	}
}
