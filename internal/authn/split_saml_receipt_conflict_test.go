package authn

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

// Two committed synthetic intents for the same generation, different batches.
// The checker double compares the full independent observation, not a flag.
func newSAMLReceipt(t *testing.T) (samlReceiptFixture, SAMLRevocationIntent) {
	t.Helper()
	ctx := t.Context()
	db, clk := newServiceDB(t), newServiceClock()
	s := NewPlatform(db, clk, audit.New(db, clk))
	b := store.SplitCellDirectoryBinding{PlatformInstanceID: store.NewID("inst"), CellInstanceID: store.NewID("inst"), TenantID: splitFirst,
		UserID: store.NewID("usr"), IDPTenant: accessDirectory, IDPSubject: accessGuest, Source: SourceDirectory, UserRole: "viewer"}
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		v, err := store.SchemaVersion(ctx, tx)
		accessOK(t, err)
		prepared := store.DatabaseRole{Role: "platform", Preparing: true}
		accessOK(t, store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, prepared))
		accessOK(t, store.SetDatabaseRole(ctx, tx, prepared, store.DatabaseRole{Role: "platform"}))
		accessOK(t, store.CreateInstance(ctx, tx, b.PlatformInstanceID, clk.Now()))
		accessOK(t, store.CreateTenant(ctx, tx, store.Tenant{ID: splitFirst, Name: "Fixture", Default: true, Created: clk.Now(), SchemaVersion: v}))
		accessOK(t, store.CreateUser(ctx, tx, store.User{ID: b.UserID, Username: "fixture", IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject,
			Role: "operator", Disabled: true, Created: clk.Now()}))
		targets, err := SAMLRevocationTargetsTx(ctx, tx, b.PlatformInstanceID, nil)
		accessOK(t, err)
		for range 2 {
			accessOK(t, s.samlRevocationIntentsTx(ctx, tx, b.UserID, []samlAssignmentDelta{{Target: targets[0], Change: samlAccountBlocked}}))
		}
		return nil
	}))
	h, list := samlReceiptWork(t, s, b.PlatformInstanceID)
	if len(list) != 2 {
		t.Fatal("missing synthetic batches")
	}
	cell := audit.Head{Seq: 4, Rows: 4, Hash: strings.Repeat("ab", 32)}
	f := samlReceiptFixture{s: s, platform: h, cell: cell, prior: b, work: list[1]}
	f.check = func(_ context.Context, target SAMLRevocationTarget, prior store.SplitCellDirectoryBinding, intent SAMLRevocationIntent, head audit.Head) error {
		if prior != b || target != list[1].Target || intent != list[1].Intent || head != cell {
			return store.ErrConflict
		}
		return nil
	}
	return f, list[0].Intent
}

func TestSplitSAMLReceiptReferences(t *testing.T) {
	f, other := newSAMLReceipt(t)
	for name, change := range map[string]func(*samlReceiptFixture){
		"platform rows": func(x *samlReceiptFixture) { x.platform.Rows++ },
		"platform hash": func(x *samlReceiptFixture) { x.platform.Hash = other.Hash },
		"prefix": func(x *samlReceiptFixture) {
			x.platform = audit.Head{Seq: other.Seq, Rows: int(other.Seq), Hash: other.Hash}
		},
		"sequence":     func(x *samlReceiptFixture) { x.work.Intent.Seq = other.Seq },
		"hash":         func(x *samlReceiptFixture) { x.work.Intent.Hash = other.Hash },
		"correlation":  func(x *samlReceiptFixture) { x.work.Intent.CorrelationID = other.CorrelationID },
		"reason":       func(x *samlReceiptFixture) { x.work.Intent.Reason = SAMLRevokeIncomplete },
		"prior role":   func(x *samlReceiptFixture) { x.work.Intent.PreviousRole = "admin" },
		"user":         func(x *samlReceiptFixture) { x.prior.UserID = store.NewID("usr") },
		"provider":     func(x *samlReceiptFixture) { x.prior.IDPTenant = accessGroup },
		"subject":      func(x *samlReceiptFixture) { x.prior.IDPSubject = accessGroup },
		"source":       func(x *samlReceiptFixture) { x.prior.Source = store.LDAPIdentityTenant },
		"unknown role": func(x *samlReceiptFixture) { x.prior.UserRole = "" },
		"installation": func(x *samlReceiptFixture) {
			x.prior.PlatformInstanceID = store.NewID("inst")
			x.work.Intent.PlatformInstanceID = x.prior.PlatformInstanceID
			x.work.Target.PlatformInstanceID = x.prior.PlatformInstanceID
		},
		"tenant":                    func(x *samlReceiptFixture) { x.prior.TenantID = splitSecond },
		"generation":                func(x *samlReceiptFixture) { x.work.Target.Generation++; x.work.Intent.Generation++ },
		"default":                   func(x *samlReceiptFixture) { x.work.Target.Default = false },
		"since":                     func(x *samlReceiptFixture) { x.work.Target.StateSince = x.work.Target.StateSince.Add(time.Millisecond) },
		"schema":                    func(x *samlReceiptFixture) { x.work.Target.SchemaVersion++ },
		"platform instance as cell": func(x *samlReceiptFixture) { x.prior.CellInstanceID = x.prior.PlatformInstanceID },
		"cell id":                   func(x *samlReceiptFixture) { x.prior.CellInstanceID = "inst_bad" },
		"cell rows":                 func(x *samlReceiptFixture) { x.cell.Rows++ },
		"cell empty":                func(x *samlReceiptFixture) { x.cell.Seq, x.cell.Rows = 0, 0 },
		"cell genesis":              func(x *samlReceiptFixture) { x.cell.Hash = audit.GenesisHash },
		"cell uppercase":            func(x *samlReceiptFixture) { x.cell.Hash = strings.ToUpper(x.cell.Hash) },
		"intent as cell":            func(x *samlReceiptFixture) { x.cell.Hash = x.work.Intent.Hash },
		"platform as cell":          func(x *samlReceiptFixture) { x.cell = x.platform },
	} {
		t.Run(name, func(t *testing.T) {
			x := f
			change(&x)
			x.check = func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, SAMLRevocationIntent, audit.Head) error {
				t.Fatal("invalid request reached cell checker")
				return nil
			}
			x.refuse(t)
		})
	}
}

func TestSplitSAMLReceiptState(t *testing.T) {
	t.Parallel()
	for name, query := range map[string]string{
		"enabled":        `UPDATE users SET disabled=0`,
		"retired":        `UPDATE users SET retired=1,idp_tenant='',idp_subject=''`,
		"local":          `UPDATE users SET idp_tenant='',idp_subject=''`,
		"subject drift":  `UPDATE users SET idp_subject=?`,
		"blob identity":  `UPDATE users SET idp_subject=cast(idp_subject AS BLOB)`,
		"new generation": `UPDATE tenants SET generation=generation+1`,
		"suspended":      `UPDATE tenants SET state='suspended'`,
		"preparing":      `UPDATE database_role SET preparing=1`,
		"combined":       `UPDATE database_role SET role='combined'`,
		"lost default":   `UPDATE tenants SET is_default=0`,
		"read only":      `PRAGMA query_only=ON`,
		"dirty":          `PRAGMA read_uncommitted=ON`,
		"checks":         `PRAGMA ignore_check_constraints=ON`,
		"deferred":       `PRAGMA defer_foreign_keys=ON`,
		"shadow":         `CREATE TEMP TABLE tenants(id TEXT)`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, _ := newSAMLReceipt(t)
			err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
				var args []any
				if name == "subject drift" {
					args = []any{idfixture.UUID(15)}
				}
				_, err := tx.ExecContext(ctx, query, args...)
				accessOK(t, err)
				if name == "suspended" {
					f.work.Target.State = SAMLTargetSuspended
				}
				before := samlCount(t, tx, `SELECT total_changes()`)
				if f.record(ctx, tx) != store.ErrConflict || before != samlCount(t, tx, `SELECT total_changes()`) {
					t.Fatal("state drift accepted or wrote data")
				}
				return store.ErrConflict
			})
			if err != store.ErrConflict {
				t.Fatal("expected rollback")
			}
		})
	}
}

func TestSplitSAMLReceiptRollback(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"ignore", "abort", "observer", "extra audit", "observer enables", "checker enables", "checker refusal", "no checker"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, _ := newSAMLReceipt(t)
			err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
				switch mode {
				case "ignore", "abort":
					raise := `RAISE(IGNORE)`
					if mode == "abort" {
						raise = `RAISE(ABORT,'synthetic failure')`
					}
					_, err := tx.ExecContext(ctx, `CREATE TRIGGER refuse_receipt BEFORE INSERT ON audit_log BEGIN SELECT `+raise+`; END`)
					accessOK(t, err)
				case "observer", "extra audit", "observer enables":
					f.s.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
						if e.Action != SAMLRevocationReceiptAction {
							return nil
						}
						switch mode {
						case "extra audit":
							return f.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "fixture.extra"})
						case "observer enables":
							return store.SetUserDisabled(ctx, tx, f.prior.UserID, false)
						default:
							return errors.New("fixture observer refused")
						}
					})
				case "checker enables", "checker refusal":
					f.check = func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, SAMLRevocationIntent, audit.Head) error {
						if mode == "checker enables" {
							return store.SetUserDisabled(ctx, tx, f.prior.UserID, false)
						}
						return errors.New("fixture withdrawal refused")
					}
				case "no checker":
					f.check = nil
				}
				return f.record(ctx, tx)
			})
			if err != store.ErrConflict {
				t.Fatal("expected neutral error and rollback")
			}
			h, err := f.s.Audit.Head(ctx)
			accessOK(t, err)
			if h != f.platform || samlCount(t, f.s.DB.SQL(), `SELECT count(*) FROM users WHERE disabled=1`) != 1 {
				t.Fatal("failed write escaped rollback")
			}
		})
	}
}
