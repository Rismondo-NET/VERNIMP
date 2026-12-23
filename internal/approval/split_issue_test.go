package approval

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type splitIssueFixture struct {
	service *Service
	clk     *clock.Fake
	p       splitrecovery.Plan
	proof   authn.Confirmation
	calls   int
}

func newSplitIssue(t *testing.T) *splitIssueFixture {
	t.Helper()
	ctx := t.Context()
	db, p := spentDatabase(t), spentExpectation(t).Plan
	now := store.T(2000)
	clk := clock.NewFake(now)
	w := audit.New(db, clk)
	if store.CreateInstance(ctx, db.SQL(), p.InstallationID, now) != nil {
		t.Fatal("synthetic instance setup failed")
	}
	// Shape-only local test account; no real password or verifier.
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		VALUES(?,'example','$argon2id$v=19$m=65536,t=2,p=4$'||hex(randomblob(11))||'$'||substr(hex(randomblob(22)),1,43),'admin',0,1)`, p.AdminID); err != nil {
		t.Fatal("synthetic admin setup failed")
	}
	if err := w.Append(ctx, audit.Event{Actor: "fixture", Action: "fixture.start"}); err != nil {
		t.Fatal(err)
	}
	var err error
	if p.H0, err = w.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		p.ProjectionSHA256, err = splitrecovery.PlanProjectionSHA256(ctx, tx, p.InstallationID, p.AdminID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return &splitIssueFixture{service: &Service{DB: db, Clock: clk, Audit: w}, clk: clk, p: p,
		proof: authn.Confirmation{Method: "password", At: now.Add(-time.Millisecond)}}
}

func (f *splitIssueFixture) bind(t *testing.T, tx *sql.Tx) context.Context {
	t.Helper()
	d, err := f.p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return WithSplitConfirmation(t.Context(), f.proof, f.p.AdminID, PurposeSplitConfirmation, d,
		func(ctx context.Context, q store.Querier) (string, error) {
			f.calls++
			if q != tx || ctx.Value(confirmationKey{}) != nil {
				t.Error("session callback outside the supplied transaction or generic proof exposed")
				return "", ErrInvalid
			}
			return f.p.AdminID, nil
		})
}

func (f *splitIssueFixture) rolledBack(t *testing.T) {
	t.Helper()
	var count int
	if err := f.service.DB.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM approvals`).Scan(&count); err != nil || count != 0 {
		t.Fatal("approval survived caller rollback")
	}
	if h, err := f.service.Audit.Head(t.Context()); err != nil || h != f.p.H0 {
		t.Fatal("unexpected journal after caller rollback")
	}
}

// The caller, never the issuer, ends the transaction. Check that even a late
// refusal returns no provisional record and leaves no durable side effects.
func (f *splitIssueFixture) refuse(t *testing.T, tx *sql.Tx, ctx context.Context) {
	t.Helper()
	got, authenticatedMS, err := f.service.CreateAndSpendSplitWithTimeTx(ctx, tx, f.p.AdminID, f.p)
	if err != ErrInvalid || got != (SpentSplit{}) || authenticatedMS != 0 {
		t.Fatal("expected neutral error, empty expectation and zero confirmation time")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal("issuer ended caller's transaction")
	}
	f.rolledBack(t)
}

func TestCreateAndSpendSplitTx(t *testing.T) {
	f := newSplitIssue(t)
	p := f.p
	var seen []string
	f.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
		if ctx.Value(confirmationKey{}) != nil {
			t.Error("generic confirmation leaked to observer")
		}
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM approvals WHERE id=?`, p.ApprovalID).Scan(&state); err != nil {
			return err
		}
		seen = append(seen, e.Action+":"+state)
		if e.Action == "approval.created" {
			f.clk.Advance(7 * time.Millisecond)
		}
		return nil
	})
	tx := spentTx(t, f.service.DB)
	ctx := f.bind(t, tx)
	got, err := f.service.CreateAndSpendSplitTx(ctx, tx, p.AdminID, p)
	if err != nil || f.calls != 1 || strings.Join(seen, ",") != "approval.created:active,approval.used:used" {
		t.Fatalf("unexpected grant sequence: err=%v checks=%d events=%v", err, f.calls, seen)
	}
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	want := SpentSplit{Plan: p, Actor: p.AdminID, AttemptID: p.AttemptID, Digest: digest, CreatedMS: 2000, UsedMS: 2007, ExpiresMS: 62000}
	if got != want || CheckSpentSplit(ctx, tx, want) != nil {
		t.Fatal("incorrect expectation or spent row")
	}
	refs := spentTestRefs(want)
	created := store.JSONString(map[string]any{"kind": "single_use", "action": "activate_tenant_separation", "objects": refs,
		"certificate": "", "bindings": nil, "actions": nil, "expires_ms": 62000, "reason": splitApprovalReason,
		"authentication": "password", "authenticated_ms": 1999, "authentication_reused": false})
	used := store.JSONString(map[string]any{"kind": "single_use", "action": "activate_tenant_separation", "used_by": p.AttemptID, "plan_sha256": digest, "named": refs})
	for i, event := range []struct{ action, detail string }{{"approval.created", created}, {"approval.used", used}} {
		var match bool
		if err := tx.QueryRowContext(ctx, `SELECT actor=? AND action=? AND object_type='approval' AND object_id=? AND outcome='ok' AND detail=? FROM audit_log WHERE seq=?`,
			p.AdminID, event.action, p.ApprovalID, event.detail, p.H0.Seq+int64(i)+1).Scan(&match); err != nil || !match {
			t.Fatal("wrong audit event")
		}
	}
	var count int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>?`, p.H0.Seq).Scan(&count) != nil || count != 2 || audit.CheckSnapshot(ctx, tx, p.H0.Seq, p.H0.Hash) != nil {
		t.Fatal("unexpected admission suffix")
	}
	// Stand in for a failed third event/register. No provisional work survives.
	if tx.Rollback() != nil {
		t.Fatal("not in the caller's transaction")
	}
	f.rolledBack(t)
	f.refuse(t, spentTx(t, f.service.DB), ctx)
	if f.calls != 1 {
		t.Fatal("replayed session after caller rollback")
	}
}

func TestCreateAndSpendSplitWithTimeTx(t *testing.T) {
	f := newSplitIssue(t)
	tx := spentTx(t, f.service.DB)
	// Neither a rounded timestamp nor the creation time matches the proof.
	f.proof.At = f.clk.Now().Add(-375*time.Millisecond - time.Nanosecond)
	want := store.Ms(f.proof.At)
	ctx := f.bind(t, tx)
	spent, authenticatedMS, err := f.service.CreateAndSpendSplitWithTimeTx(ctx, tx, f.p.AdminID, f.p)
	if err != nil || authenticatedMS != want || authenticatedMS >= spent.CreatedMS {
		t.Fatal("incorrect original confirmation time")
	}
	if CheckSplitHistory(t.Context(), tx, spent, authenticatedMS) != nil ||
		CheckSplitHistory(t.Context(), tx, spent, spent.CreatedMS) != ErrInvalid || f.calls != 1 {
		t.Fatal("history did not bind the single checked confirmation")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.rolledBack(t)
}

func TestCreateAndSpendSplitTxConfirmation(t *testing.T) {
	f := newSplitIssue(t)
	for _, name := range []string{"absent", "generic", "reused", "already checked", "MCP", "MCP attribution", "portal", "team", "scoped", "wrong plan", "disabled", "expired", "wrong session"} {
		t.Run(name, func(t *testing.T) {
			tx := spentTx(t, f.service.DB)
			b := *f
			if name == "reused" {
				b.proof.Reused = true
			}
			ctx := b.bind(t, tx)
			switch name {
			case "absent":
				ctx = t.Context()
			case "generic":
				ctx = WithConfirmation(t.Context(), b.proof, func(context.Context, store.Querier) error { return nil })
			case "already checked":
				if CheckSplitConfirmation(ctx, tx, b.p.AdminID, b.p, b.clk.Now()) != nil {
					t.Fatal("precheck failed")
				}
			case "MCP":
				ctx = WithMCPToken(ctx, "fixture", "admin")
			case "MCP attribution":
				ctx = audit.WithMCPToken(ctx, "fixture")
			case "portal":
				ctx = WithPortalGrant(ctx, "fixture", b.p.ApprovalID)
			case "team":
				ctx = audit.WithActingTeam(ctx, "fixture")
			case "scoped":
				ctx = authz.WithReadScope(ctx, authz.Scope{})
			case "wrong plan":
				b.p.TenantName += " 2"
			case "disabled":
				if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled=1`); err != nil {
					t.Fatal(err)
				}
			case "expired":
				b.p.DeadlineMS = b.clk.Now().UnixMilli()
				ctx = b.bind(t, tx)
			case "wrong session":
				d, err := b.p.Digest()
				if err != nil {
					t.Fatal(err)
				}
				ctx = WithSplitConfirmation(t.Context(), b.proof, b.p.AdminID, PurposeSplitConfirmation, d,
					func(context.Context, store.Querier) (string, error) { return store.NewID("usr"), nil })
			}
			b.refuse(t, tx, ctx)
		})
	}
}

func TestCreateAndSpendSplitTxSource(t *testing.T) {
	f := newSplitIssue(t)
	for _, name := range []string{"projection", "later event", "wrong hash", "different installation", "role", "existing id", "prior spend", "shadow"} {
		t.Run(name, func(t *testing.T) {
			b := *f
			tx := spentTx(t, b.service.DB)
			var err error
			switch name {
			case "projection":
				_, err = tx.ExecContext(t.Context(), `UPDATE users SET display_name='Example Two'`)
			case "later event":
				err = b.service.Audit.AppendTx(t.Context(), tx, audit.Event{Actor: "fixture", Action: "fixture.later"})
			case "wrong hash":
				b.p.H0.Hash = strings.Repeat("f", 64)
			case "different installation":
				b.p.InstallationID = store.NewID("inst")
			case "role":
				_, err = tx.ExecContext(t.Context(), `UPDATE database_role SET role='platform'`)
			case "existing id", "prior spend":
				e := spentExpectation(t)
				if name == "prior spend" {
					e.AttemptID = b.p.AttemptID
				} else {
					e.Plan.ApprovalID = b.p.ApprovalID
				}
				seedSpent(t, tx, e)
			case "shadow":
				_, err = tx.ExecContext(t.Context(), `CREATE TEMP VIEW approvals AS SELECT * FROM main.approvals`)
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx := b.bind(t, tx)
			var before, after int
			if tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil {
				t.Fatal("missing changes count")
			}
			got, err := b.service.CreateAndSpendSplitTx(ctx, tx, b.p.AdminID, b.p)
			if err != ErrInvalid || got != (SpentSplit{}) || tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after) != nil || before != after {
				t.Fatal("invalid source did not stop before writing")
			}
			if tx.Rollback() != nil {
				t.Fatal("caller could not roll back")
			}
			f.rolledBack(t)
		})
	}
	reader, err := store.OpenReadOnly(t.Context(), f.service.DB.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx := spentTx(t, reader)
	f.refuse(t, tx, f.bind(t, tx))
}

func TestCreateAndSpendSplitTxWriteFailures(t *testing.T) {
	f := newSplitIssue(t)
	for name, sqlText := range map[string]string{
		"ignored insert":     `CREATE TRIGGER fixture BEFORE INSERT ON approvals BEGIN SELECT RAISE(IGNORE); END`,
		"ignored transition": `CREATE TRIGGER fixture BEFORE UPDATE ON approvals BEGIN SELECT RAISE(IGNORE); END`,
		"aborted transition": `CREATE TRIGGER fixture BEFORE UPDATE ON approvals BEGIN SELECT RAISE(ABORT,'fixture failure'); END`,
		"missing creation":   `CREATE TRIGGER fixture BEFORE INSERT ON audit_log WHEN NEW.action='approval.created' BEGIN SELECT RAISE(IGNORE); END`,
		"missing use":        `CREATE TRIGGER fixture BEFORE INSERT ON audit_log WHEN NEW.action='approval.used' BEGIN SELECT RAISE(IGNORE); END`,
		"approver alert":     `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms) VALUES('fixture','approval','other','approver_disabled','open','fixture',1,1)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := spentTx(t, f.service.DB)
			if _, err := tx.ExecContext(t.Context(), sqlText); err != nil {
				t.Fatal(err)
			}
			f.refuse(t, tx, f.bind(t, tx))
		})
	}
}

func TestCreateAndSpendSplitTxFreshThroughUse(t *testing.T) {
	f := newSplitIssue(t)
	f.clk.Advance(InitializeConfirmationMaxAge)
	f.p.DeadlineMS = f.clk.Now().Add(time.Minute).UnixMilli()
	f.proof.At = f.clk.Now().Add(-InitializeConfirmationMaxAge)
	created := false
	f.service.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
		if e.Action != "approval.created" {
			t.Error("stale proof reached consumption")
		}
		created = true
		f.clk.Advance(time.Nanosecond)
		return nil
	})
	tx := spentTx(t, f.service.DB)
	f.refuse(t, tx, f.bind(t, tx))
	if !created || f.calls != 1 {
		t.Fatal("two-minute boundary or session count incorrect")
	}
}

func TestCreateAndSpendSplitTxObservers(t *testing.T) {
	for _, name := range []string{"pre-used", "replaced", "changed refs", "automatic", "backwards", "at deadline", "at expiry", "late deadline", "extra event", "wrong final state", "projection drift", "observer error"} {
		t.Run(name, func(t *testing.T) {
			f := newSplitIssue(t)
			if name == "at expiry" {
				f.p.DeadlineMS = 90000
			}
			var reached bool
			f.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, event audit.Event, _ time.Time) error {
				var err error
				if event.Action == "approval.created" {
					switch name {
					case "pre-used":
						_, err = tx.ExecContext(ctx, `UPDATE approvals SET used_by='other',used_ms=1`)
					case "replaced":
						_, err = tx.ExecContext(ctx, `UPDATE approvals SET superseded_by='other'`)
					case "changed refs":
						_, err = tx.ExecContext(ctx, `UPDATE approvals SET objects=objects||' '`)
					case "automatic":
						_, err = tx.ExecContext(ctx, `UPDATE approvals SET auto=1`)
					case "backwards":
						f.clk.StepBack(time.Millisecond)
					case "at deadline":
						f.clk.Set(store.T(f.p.DeadlineMS))
					case "at expiry":
						f.clk.Advance(splitApprovalTTL)
					default:
						return nil
					}
				} else if event.Action == "approval.used" {
					switch name {
					case "late deadline":
						f.clk.Set(store.T(f.p.DeadlineMS))
					case "extra event":
						err = f.service.Audit.AppendTx(ctx, tx, audit.Event{Actor: "fixture", Action: "fixture.extra"})
					case "wrong final state":
						_, err = tx.ExecContext(ctx, `UPDATE approvals SET state='active'`)
					case "projection drift":
						_, err = tx.ExecContext(ctx, `UPDATE users SET display_name='Example Two'`)
					case "observer error":
						reached = true
						return errors.New("fixture observer refused")
					default:
						t.Error("invalid transition emitted approval.used")
					}
				} else {
					return nil
				}
				reached = err == nil
				return err
			})
			tx := spentTx(t, f.service.DB)
			f.refuse(t, tx, f.bind(t, tx))
			if !reached {
				t.Fatal("failure point not exercised")
			}
		})
	}
}
