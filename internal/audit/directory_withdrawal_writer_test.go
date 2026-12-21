package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestAppendDirectoryWithdrawalTxExact(t *testing.T) {
	for name, effects := range map[string]DirectoryWithdrawalEffects{
		"disabled": {Disabled: true},
		"groups":   {GroupsRemoved: 2},
		"tokens":   {TokensRevoked: 1<<53 + 1},
		"singles":  {SinglesRevoked: 4},
		"all":      {Disabled: true, GroupsRemoved: 2, TokensRevoked: 3, SinglesRevoked: 4, StandingRetained: 5},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := WithActingTeam(t.Context(), "fixture")
			w, o := withdrawalFixture(t)
			before := Head{Hash: GenesisHash}
			if name != "disabled" {
				appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.prior"})
				before = withdrawalHead(t, w)
			}
			want := withdrawalEvent(o)
			want.Outcome = OutcomeOK
			want.Detail["disabled"] = effects.Disabled
			want.Detail["groups_removed"], want.Detail["tokens_revoked"] = effects.GroupsRemoved, effects.TokensRevoked
			want.Detail["singles_revoked"], want.Detail["standing_retained"] = effects.SinglesRevoked, effects.StandingRetained
			raw, err := json.Marshal(want.Detail)
			if err != nil {
				t.Fatal(err)
			}
			h := Head{Seq: before.Seq + 1, Rows: before.Rows + 1, Hash: rowHash(before.Hash, 100, want, string(raw))}
			calls := 0
			w.Observe(func(ctx context.Context, tx *sql.Tx, got Event, at time.Time) error {
				calls++
				d, err := json.Marshal(got.Detail)
				if err != nil || string(d) != string(raw) || store.Ms(at) != 100 || got.Actor != want.Actor || got.Action != want.Action ||
					got.Outcome != want.Outcome || got.ObjectType != want.ObjectType || got.ObjectID != o.UserID ||
					len(attributeTeam(ctx, got).Detail) != 9 || CheckSnapshot(ctx, tx, h.Seq, h.Hash) != nil {
					t.Fatal("observer did not see the exact provisional receipt")
				}
				return nil
			})
			err = w.db.Tx(ctx, func(tx *sql.Tx) error {
				if err := w.AppendDirectoryWithdrawalTx(ctx, tx, o, effects); err != nil {
					return err
				}
				checkWithdrawalReceipt(t, tx, h, o, store.ErrConflict) // writer is not a fresh reader
				return nil
			})
			if err != nil || calls != 1 || withdrawalHead(t, w) != h {
				t.Fatal("expected exactly one committed receipt")
			}
			checkWithdrawalReceipt(t, withdrawalReader(t, w), h, o, nil)
		})
	}
}

func TestAppendDirectoryWithdrawalTxRollback(t *testing.T) {
	for _, mode := range []string{"caller", "observer", "observer-write", "observer-rollback", "ignored", "substituted", "aborted", "extra-row", "sequence-gap"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			w, o := withdrawalFixture(t)
			appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.prior"})
			before := withdrawalHead(t, w)
			stop := errors.New("fixture refusal")
			observed := false
			w.Observe(func(ctx context.Context, tx *sql.Tx, e Event, at time.Time) error {
				observed = true
				switch mode {
				case "observer":
					return stop
				case "observer-write":
					_, err := tx.ExecContext(ctx, `UPDATE setup_guide SET updated_by='fixture:extra'`)
					return err
				case "observer-rollback":
					_, err := tx.ExecContext(ctx, `ROLLBACK TO before_receipt`)
					return err
				}
				return nil
			})
			setup := map[string]string{
				// Even an identical row and total delta of one cannot replace the direct insert.
				"substituted": `PRAGMA recursive_triggers=OFF;
					CREATE TRIGGER fixture_copy BEFORE INSERT ON audit_log BEGIN
					INSERT INTO audit_log(seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
					VALUES(2,NEW.ts_ms,NEW.actor,NEW.action,NEW.object_type,NEW.object_id,NEW.outcome,NEW.detail,NEW.prev_hash,NEW.hash);
					SELECT RAISE(IGNORE); END`,
				"ignored": `CREATE TRIGGER fixture_skip BEFORE INSERT ON audit_log BEGIN SELECT RAISE(IGNORE); END`,
				"aborted": `CREATE TRIGGER fixture_fail BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'fixture'); END`,
				"extra-row": `CREATE TRIGGER fixture_extra AFTER INSERT ON audit_log WHEN NEW.action='directory.access_revoked' BEGIN
					INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'fixture','fixture.extra','ok',NEW.hash,'invalid'); END`,
				"sequence-gap":      `UPDATE sqlite_sequence SET seq=seq+1 WHERE name='audit_log'`,
				"observer-rollback": `SAVEPOINT before_receipt`,
			}[mode]
			err := w.db.Tx(ctx, func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, `UPDATE setup_guide SET updated_by='fixture:pending'`); err != nil {
					t.Fatal(err)
				}
				if setup != "" {
					if _, err := tx.ExecContext(ctx, setup); err != nil {
						t.Fatal(err)
					}
				}
				var baseline int64
				if tx.QueryRowContext(ctx, `SELECT total_changes() FROM setup_guide WHERE updated_by='fixture:pending'`).Scan(&baseline) != nil {
					t.Fatal("expected provisional caller change")
				}
				err := w.AppendDirectoryWithdrawalTx(ctx, tx, o, DirectoryWithdrawalEffects{Disabled: true})
				if mode == "substituted" {
					var copied bool
					v, checkErr := verifyChain(ctx, tx)
					if checkErr != nil || !v.OK || v.HeadSeq != before.Seq+1 ||
						tx.QueryRowContext(ctx, `SELECT changes()=0 AND total_changes()-?=1`, baseline).Scan(&copied) != nil || !copied {
						t.Fatal("expected valid trigger copy but no direct insert")
					}
				}
				if mode == "caller" {
					if err != nil {
						t.Fatal("expected provisional success")
					}
					return stop
				}
				if err == nil {
					t.Fatal("unverified append accepted")
				}
				return err
			})
			wantObserved := mode == "caller" || mode == "observer" || mode == "observer-write" || mode == "observer-rollback"
			want := store.ErrConflict
			if mode == "caller" || mode == "observer" {
				want = stop
			}
			if !errors.Is(err, want) || observed != wantObserved || withdrawalHead(t, w) != before {
				t.Fatal("unexpected refusal, observer invocation or head after rollback")
			}
			fresh := withdrawalReader(t, w)
			var clean bool
			if fresh.QueryRowContext(ctx, `SELECT count(*)=1 AND count(updated_by)=0 FROM setup_guide`).Scan(&clean) != nil || !clean {
				t.Fatal("preceding fixture change did not roll back")
			}
			checkWithdrawalReceipt(t, fresh, before, o, store.ErrConflict)
		})
	}
}
