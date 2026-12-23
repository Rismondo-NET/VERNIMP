package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func maintenanceJournalCheck(scope context.Context, a, c *App, target authn.SAMLRevocationTarget, pin, platformPin os.FileInfo, instance string, head audit.Head) authn.SAMLGuestJournalCheck {
	p, boundDB, boundJournal := a.Platform, c.DB, c.Audit
	return func(request context.Context, row authn.SAMLRevocationTarget, db *store.DB, w *audit.Writer) error {
		if scope.Err() != nil || request == nil || request.Err() != nil || row != target || db != boundDB || w != boundJournal ||
			c.DB != boundDB || c.Audit != boundJournal || c.Platform != p || a.Platform != p || len(a.splitCells) != 1 || a.splitCells[0] != c {
			return store.ErrConflict
		}
		r, err := a.guestReader(row, c, pin)(request)
		if err != nil {
			return err
		}
		file, err := os.Lstat(p.DB.Path())
		if err != nil || !os.SameFile(file, platformPin) {
			return errors.Join(store.ErrConflict, r.Close())
		}
		return errors.Join(r.Tx(request, func(tx *sql.Tx) error {
			actual, _, err := store.GetInstance(request, tx)
			if err != nil || actual != instance {
				return store.ErrConflict
			}
			observed, err := splitSnapshotHead(request, tx)
			if err != nil || observed != head {
				return store.ErrConflict
			}
			return audit.CheckSnapshot(request, tx, head.Seq, head.Hash)
		}), r.Close())
	}
}

// Start a synthetic split fixture with the actual prepared platform. The cell
// is new, not the original combined database. This is NOT an installed flip.
func (f proxyStageFixture) openPair(t *testing.T) (*App, store.SplitCellDirectoryBinding) {
	t.Helper()
	ctx := t.Context()
	s, account := f.site, f.want.accounts[0]
	cfg := s.cfg
	cfg.Database = filepath.Join(filepath.Dir(f.path), filepath.Base(cfg.Database))
	b := store.SplitCellDirectoryBinding{PlatformInstanceID: f.intent.installation, TenantID: f.intent.tenant, CellInstanceID: store.NewID("inst"), UserID: account.UserID, IDPTenant: account.IDPTenant, IDPSubject: account.IDPSubject, Source: authn.SourceDirectory, UserRole: "admin"}
	v, err := vault.Load(cfg.KEKFile, 1)
	splitCheck(t, err)
	defer v.Zero()
	p, err := store.OpenExisting(ctx, f.path)
	splitCheck(t, err)
	splitCheck(t, store.SetDatabaseRole(ctx, p.SQL(), store.DatabaseRole{Role: "platform", Preparing: true}, store.DatabaseRole{Role: "platform"}))
	k := &keystore.Keystore{Vault: v, Clock: s.clk}
	ring, err := k.LoadTenantVault(ctx, p, b.TenantID)
	splitCheck(t, errors.Join(err, p.Close()))
	defer ring.Zero()
	dbfixture.Seed(t, cfg.Database)
	c, err := store.OpenExisting(ctx, cfg.Database)
	splitCheck(t, err)
	splitCheck(t, store.SetDatabaseRole(ctx, c.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "tenant", TenantID: b.TenantID, PlatformInstanceID: b.PlatformInstanceID}))
	splitCheck(t, store.CreateInstance(ctx, c.SQL(), b.CellInstanceID, s.clk.Now()))
	splitCheck(t, (&keystore.Keystore{Vault: ring, Clock: s.clk}).CheckKEK(ctx, c))
	splitCheck(t, store.CreateUser(ctx, c.SQL(), store.User{ID: b.UserID, Username: b.Source + ":" + b.IDPTenant + ":" + b.IDPSubject, Role: b.UserRole, IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: s.clk.Now()}))
	splitCheck(t, c.Close())
	opt := constructionOptions(s)
	opt.Split = true
	a, err := New(ctx, cfg, opt)
	splitCheck(t, err)
	return a, b
}

func TestMigratedSignedDenial(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"observed", "missingFence", "lostAfterCommit", "wrongRole"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			migratedSignedDenial(t, mode)
		})
	}
}

func migratedSignedDenial(t *testing.T, mode string) {
	f := prepareProxyStage(t, proxyForExchange)
	a, b := f.openPair(t)
	defer func() { splitCheck(t, a.Close()) }()
	ctx := t.Context()
	p, c := a.Platform, a.splitCells[0]
	fed := authn.Federation{Service: p.Auth, RedirectURI: f.want.acs}
	start, err := fed.StartSignIn(ctx)
	splitCheck(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	if req.ACS != f.want.acs {
		t.Fatal("unexpected callback origin")
	}
	in := authn.Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: f.idp.Response(t, samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, IssueInstant: f.site.clk.Now(), ObjectID: b.IDPSubject, Groups: []string{f.want.settings.Roles.Groups[0].Group}, SignBoth: true})}
	f.site.clk.Advance(time.Second)
	splitCheck(t, c.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.cell", ObjectID: b.TenantID}))
	if !c.stateChange.TryLock() {
		t.Fatal("busy generation")
	}
	defer c.stateChange.Unlock()
	var target authn.SAMLRevocationTarget
	splitCheck(t, p.DB.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := authn.SAMLRevocationTargetsTx(ctx, tx, b.PlatformInstanceID, nil)
		if err != nil || len(rows) != 1 || rows[0].TenantID != b.TenantID || !p.Audit.MatchesTenant(ctx, tx, b.TenantID, c.DB, c.Audit) {
			return store.ErrConflict
		}
		target = rows[0]
		return nil
	}))
	pp, err := os.Lstat(p.DB.Path())
	splitCheck(t, err)
	cp, err := os.Lstat(c.DB.Path())
	splitCheck(t, err)
	if !c.admission.closeIdle() || !c.drainedForHandoff(ctx, false) {
		t.Fatal("cannot fence generation")
	}
	scope, revoke := context.WithCancel(ctx)
	defer revoke()
	h, err := c.Audit.Head(ctx)
	splitCheck(t, err)
	check := maintenanceJournalCheck(scope, a, c, target, cp, pp, b.CellInstanceID, h)
	splitCheck(t, check(ctx, target, c.DB, c.Audit))
	open := a.guestPlatformReader(pp)
	account := f.want.accounts[0]
	before, err := p.Audit.Head(ctx)
	splitCheck(t, err)
	// The synthetic fixture retains the preparation prefix and reads the suffix
	// separately. It is not an independent durable restart authority.
	calls := 0
	var cellChecked, cellClean bool
	evidence := func(ctx context.Context) (audit.Head, authn.SAMLRevocationIntent, error) {
		calls++
		var head audit.Head
		var order authn.SAMLRevocationIntent
		r, err := open(ctx)
		if err != nil {
			return head, order, err
		}
		err = errors.Join(r.Tx(ctx, func(pt *sql.Tx) error {
			head, err = splitSnapshotHead(ctx, pt)
			if err != nil || head.Seq != before.Seq+2 || audit.CheckSnapshot(ctx, pt, f.head.Seq, f.head.Hash) != nil || audit.CheckSnapshot(ctx, pt, before.Seq, before.Hash) != nil {
				return store.ErrConflict
			}
			orders, err := authn.ReadSAMLRevocationIntentsTx(ctx, pt, b.PlatformInstanceID, head)
			if err != nil || len(orders) != 1 || orders[0].UserID != b.UserID || orders[0].SAMLCellGeneration != target.SAMLCellGeneration || orders[0].Reason != authn.SAMLRevokeReconcile {
				return store.ErrConflict
			}
			order = orders[0]
			cell, err := a.guestReader(target, c, cp)(ctx)
			if err != nil {
				return err
			}
			return errors.Join(cell.Tx(ctx, func(ct *sql.Tx) error {
				cellChecked = true
				err := a.checkMigratedCellTx(ctx, pt, ct, target, account, b)
				cellClean = err == nil
				return err
			}), cell.Close())
		}), r.Close())
		return head, order, err
	}
	plan := authn.SAMLReconcilePlan{Account: account, Generation: target.SAMLCellGeneration, CommittedEvidence: evidence, OpenPlatformReader: open, CheckJournal: check, CellDB: c.DB, CellAudit: c.Audit}
	wantCalls := 1
	wantErr := error(store.ErrConflict)
	switch mode {
	case "observed":
		wantErr = nil // confirmed denial, not successful authentication
	case "missingFence":
		plan.CheckJournal = nil
		wantCalls = 0
	case "wrongRole":
		b.UserRole = "viewer"
	case "lostAfterCommit":
		plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) { revoke(); return open(ctx) }
	}
	if err := fed.DenySAMLReconcile(ctx, in, plan); !errors.Is(err, wantErr) || calls != wantCalls || c.admission.open() {
		t.Fatalf("unexpected denial verification: err=%v evidence calls=%d", err, calls)
	}
	if cellChecked != (wantCalls == 1) || cellClean != (mode == "observed" || mode == "lostAfterCommit") {
		t.Fatal("unexpected cell evidence")
	}
	after, err := p.Audit.Head(ctx)
	splitCheck(t, err)
	if after.Seq != before.Seq+int64(2*wantCalls) {
		t.Fatal("unexpected denial count")
	}
	if mode == "lostAfterCommit" && scope.Err() == nil {
		t.Fatal("did not reach post-commit readback")
	}
	for _, db := range []*store.DB{p.DB, c.DB} {
		var n int
		splitCheck(t, db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&n))
		if n != 0 {
			t.Fatal("denial issued a session")
		}
	}
	cellAfter, err := c.Audit.Head(ctx)
	splitCheck(t, err)
	if cellAfter != h {
		t.Fatal("denial changed cell journal")
	}
}
