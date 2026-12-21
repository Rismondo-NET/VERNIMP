package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type guestPrepareFixture struct {
	splitSAMLFixture
	fed        Federation
	flow       store.SignInFlow
	in         Callback
	plan       SAMLGuestPlan
	bindings   []store.SplitCellDirectoryBinding
	journals   map[string]audit.TenantJournal
	gateOpen   bool
	readyCalls int
}

func newGuestPrepare(t *testing.T, login samldouble.Login) *guestPrepareFixture {
	t.Helper()
	f, first, second := guestCells(t)
	return prepareGuestFlow(t, login, f, first, second)
}

func prepareGuestFlow(t *testing.T, login samldouble.Login, f splitSAMLFixture, first, second TenantAccess) *guestPrepareFixture {
	t.Helper()
	ctx := t.Context()
	p := &guestPrepareFixture{splitSAMLFixture: f}
	ready := func() bool {
		p.readyCalls++
		return p.gateOpen
	}
	p.journals = map[string]audit.TenantJournal{
		splitFirst:  {Writer: first.Audit, Generation: 1, Default: true, Ready: ready},
		splitSecond: {Writer: second.Audit, Generation: 1, Ready: ready},
	}
	p.service.Audit.BindTenantJournals(p.journals)
	p.plan.PlatformInstanceID = p.platformID
	platformPath := p.service.DB.Path()
	p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
		return store.OpenReadOnly(ctx, platformPath)
	}
	pins := []SAMLGuestCell{
		{SAMLCellGeneration: SAMLCellGeneration{p.platformID, splitFirst, 1}, DB: first.DB, Audit: first.Audit},
		{SAMLCellGeneration: SAMLCellGeneration{p.platformID, splitSecond, 1}, DB: second.DB, Audit: second.Audit},
	}
	for n := range pins {
		c := &pins[n]
		path := c.DB.Path()
		c.OpenReader = func(ctx context.Context) (*store.DB, error) {
			return store.OpenReadOnly(ctx, path)
		}
		c.CellInstanceID = store.NewID("inst")
		accessOK(t, store.CreateInstance(ctx, c.DB.SQL(), c.CellInstanceID, p.clk.Now()))
		accessOK(t, c.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.cell", ObjectID: c.TenantID}))
		var err error
		c.Head, err = c.Audit.Head(ctx)
		accessOK(t, err)
	}
	p.plan.Cells = slices.Clone(pins)
	p.plan.CheckJournal = func(ctx context.Context, target SAMLRevocationTarget, db *store.DB, writer *audit.Writer) error {
		j, ok := p.journals[target.TenantID]
		if !ok || ctx.Err() != nil || p.gateOpen || target.State != SAMLTargetActive || j.Default != target.Default ||
			j.Generation != target.Generation || j.Writer != writer {
			return store.ErrConflict
		}
		for _, c := range pins {
			if c.SAMLCellGeneration == target.SAMLCellGeneration && c.DB == db && c.Audit == writer {
				return nil
			}
		}
		return store.ErrConflict
	}
	p.plan.Check = func(ctx context.Context, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding, head audit.Head) error {
		n := len(p.bindings)
		p.bindings = append(p.bindings, b)
		if n >= len(pins) || target.SAMLCellGeneration != pins[n].SAMLCellGeneration || target.State != SAMLTargetActive ||
			b.CellInstanceID != pins[n].CellInstanceID || head != pins[n].Head || b.IDPTenant != accessDirectory || b.IDPSubject != accessGuest ||
			b.UserID != p.bindings[0].UserID || !samlInternalID(b.UserID, "usr_") || b.Source != SourceDirectory || b.UserRole != "" {
			return store.ErrConflict
		}
		db, err := store.OpenReadOnly(ctx, pins[n].DB.Path())
		if err != nil {
			return err
		}
		defer db.Close()
		return db.Tx(ctx, func(tx *sql.Tx) error {
			if samlCount(t, tx, `SELECT count(*) FROM approvals`) != 0 || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil {
				return store.ErrConflict
			}
			return store.CheckSplitCellDirectoryAbsent(ctx, tx, b, SourceDirectory)
		})
	}
	p.fed = Federation{Service: p.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}
	start, err := p.fed.StartSignIn(ctx)
	accessOK(t, err)
	p.flow, err = store.GetSignInFlow(ctx, p.service.DB.SQL(), start.FlowID)
	accessOK(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	login.RequestID, login.EntityID, login.ACS = req.ID, req.Issuer, req.ACS
	login.IssueInstant, login.ObjectID = p.clk.Now(), accessGuest
	p.in = Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: p.idp.Response(t, login)}
	p.clk.Advance(time.Second)
	p.plan.PlatformHead, err = p.service.Audit.Head(ctx)
	accessOK(t, err)
	return p
}

func TestSplitSAMLGuestPrepareCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"unassigned second", "two roles", "second only", "explicit platform", "prior test"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			group, selected := accessGroup, splitFirst
			if mode == "second only" {
				group, selected = splitOtherGroup, splitSecond
			}
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{group}})
			switch mode {
			case "two roles", "second only":
				p.lossMapping(t, splitSecond, group, authz.Admin)
			case "explicit platform":
				p.lossMapping(t, store.PlatformTarget, group, authz.Admin)
			case "prior test":
				cfg, err := p.fed.Settings(ctx)
				accessOK(t, err)
				cfg.TestedSubject, cfg.Tested = accessGuest, p.clk.Now()
				accessOK(t, store.PutSignInSettings(ctx, p.service.DB.SQL(), cfg))
			}
			out, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan)
			accessOK(t, err)
			if len(p.bindings) != 2 || out.UserID != p.bindings[0].UserID || out.Selected != (SAMLCellGeneration{p.platformID, selected, 1}) {
				t.Fatal("missing exact all-cell check or wrong committed selection")
			}
			tx := samlReceiptSnapshot(t, p.service)
			u, err := store.GetUserByIdentity(ctx, tx, accessDirectory, accessGuest)
			accessOK(t, err)
			if u.ID != out.UserID || samlCount(t, tx, `SELECT count(*) FROM sessions`) != 0 ||
				samlCount(t, tx, `SELECT count(*) FROM users WHERE directory_verified_ms IS NOT NULL AND id=?`, u.ID) != 0 {
				t.Fatal("wrong staged identity or admission side effect")
			}
			switch mode {
			case "unassigned second", "prior test":
				p.checkGuestAccess(t, u, 1, authz.Operator, "")
				if samlCount(t, tx, `SELECT count(*) FROM sign_in_settings WHERE tested_subject=?`, accessGuest) != 0 {
					t.Fatal("prior sign-in test not invalidated")
				}
			case "two roles":
				p.checkGuestAccess(t, u, 1, authz.Operator, authz.Admin)
			case "second only", "explicit platform":
				roles, err := storedAccess(ctx, tx, u)
				accessOK(t, err)
				if roles.RoleFor(splitSecond) != authz.Admin || (mode == "second only" && (u.Role != string(authz.Requester) || roles.RoleFor(splitFirst) != "")) ||
					(mode == "explicit platform" && roles.RoleFor(store.PlatformTarget) != authz.Admin) {
					t.Fatal("incorrect default projection or platform authority")
				}
			}
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			rows := p.decisionRows(t, p.plan.PlatformHead, 2)
			if rows[0].Action != "user.created" || rows[0].ObjectID != u.ID || len(rows[0].Detail) != 2 ||
				rows[1].Action != "session.sign_in" || rows[1].Outcome != audit.OutcomeDenied || rows[1].ObjectID != "" {
				t.Fatal("expected only account creation and denial")
			}
			for _, cell := range p.plan.Cells {
				h, err := cell.Audit.Head(ctx)
				accessOK(t, err)
				if h != cell.Head || samlCount(t, cell.DB.SQL(), `SELECT count(*) FROM users`) != 0 {
					t.Fatal("preparation wrote to a cell")
				}
			}
			p.plan.PlatformHead, err = p.service.Audit.Head(ctx)
			accessOK(t, err)
			if again, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan); err != store.ErrConflict || again != (SAMLGuestPreparation{}) || len(p.bindings) != 2 {
				t.Fatal("reused a finished exchange")
			}
			p.decisionRows(t, p.plan.PlatformHead, 0)
		})
	}
}

func TestSplitSAMLGuestPrepareEvidence(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing reader", "live reader", "swapped reader", "no checker", "unconfirmed second", "missing second", "extra generation", "duplicate generation",
		"reordered", "wrong platform", "wrong generation", "reused instance", "wrong instance", "other db", "other writer",
		"stale platform", "cell prefix", "wrong rows", "suspended", "unavailable", "different user ID", "matching user ID",
		"late projection", "stop during check", "expired during check", "audit failure", "unexpected update"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}})
			cells, q := p.plan.Cells, p.service.DB.SQL()
			second := cells[1]
			// A successful callback alone must never be sufficient. Exercise
			// the independent final reader even on an unmapped generation.
			accept := func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, audit.Head) error {
				return nil
			}
			project := func(c SAMLGuestCell, id, subject string) {
				accessOK(t, store.CreateUser(ctx, c.DB.SQL(), store.User{ID: id, Username: "fixture", Role: string(authz.Viewer),
					IDPTenant: accessDirectory, IDPSubject: subject, Disabled: true, Created: p.clk.Now()}))
			}
			switch mode {
			case "missing reader":
				cells[1].OpenReader = nil
			case "live reader":
				cells[1].OpenReader = func(context.Context) (*store.DB, error) { return second.DB, nil }
			case "swapped reader":
				cells[1].OpenReader = cells[0].OpenReader
			case "no checker":
				p.plan.Check = nil
			case "unconfirmed second":
				check := p.plan.Check
				p.plan.Check = func(ctx context.Context, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding, h audit.Head) error {
					if err := check(ctx, target, b, h); err != nil || target.TenantID == splitSecond {
						return errors.New("fixture unavailable")
					}
					return nil
				}
			case "missing second":
				p.plan.Cells = cells[:1]
			case "extra generation":
				p.plan.Cells = append(cells, second)
			case "duplicate generation":
				cells[1].SAMLCellGeneration = cells[0].SAMLCellGeneration
			case "reordered":
				slices.Reverse(cells)
			case "wrong platform":
				cells[1].PlatformInstanceID = store.NewID("inst")
			case "wrong generation":
				cells[1].Generation++
			case "reused instance":
				cells[1].CellInstanceID = cells[0].CellInstanceID
			case "wrong instance":
				cells[1].CellInstanceID = store.NewID("inst")
				p.plan.Check = accept
			case "other db":
				cells[1].DB = cells[0].DB
			case "other writer":
				cells[1].Audit = cells[0].Audit
			case "stale platform":
				accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
			case "cell prefix":
				accessOK(t, second.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
			case "wrong rows":
				cells[1].Head.Rows++
			case "suspended":
				accessOK(t, store.ChangeTenantState(ctx, q, splitSecond, "active", "suspended", p.clk.Now()))
			case "unavailable":
				delete(p.journals, splitSecond)
			case "different user ID":
				project(second, store.NewID("usr"), accessGuest)
				p.plan.Check = accept
			case "matching user ID", "late projection", "stop during check", "expired during check":
				check := p.plan.Check
				p.plan.Check = func(ctx context.Context, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding, h audit.Head) error {
					if err := check(ctx, target, b, h); err != nil || target.TenantID != splitSecond {
						return err
					}
					switch mode {
					case "matching user ID":
						project(second, b.UserID, splitOtherGroup)
					case "late projection":
						project(cells[0], store.NewID("usr"), b.IDPSubject)
					case "stop during check":
						clear(p.journals)
					case "expired during check":
						p.clk.Advance(SignInFlowLifetime)
					}
					return nil
				}
			case "audit failure", "unexpected update":
				p.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
					if e.Action != "session.sign_in" {
						return nil
					}
					if mode == "audit failure" {
						return errors.New("fixture denial failure")
					}
					_, err := tx.ExecContext(ctx, `UPDATE users SET display_name='fixture' WHERE id=?`, p.root.ID)
					return err
				})
			}
			before, err := p.service.Audit.Head(ctx)
			accessOK(t, err)
			p.refuse(t)
			p.decisionRows(t, before, 0)
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowExchanging, "")
			if mode == "unconfirmed second" && len(p.bindings) != 2 {
				t.Fatal("unassigned second generation was not checked")
			}
		})
	}
}

func TestSplitSAMLGuestPrepareFences(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"unbound", "not verified", "missing groups", "overage", "no assignment", "pending current",
		"pending missing", "history", "receipt without intent", "existing", "existing without binding", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			login := samldouble.Login{Groups: []string{accessGroup}}
			switch mode {
			case "missing groups":
				login = samldouble.Login{Roles: []string{entraid.RoleAdmin}}
			case "overage":
				login = samldouble.Login{GroupsOverage: true}
			case "no assignment":
				login.Groups = []string{splitOtherGroup}
			}
			p := newGuestPrepare(t, login)
			state, code, suffix := store.FlowFailed, entraid.Internal, 1
			var u store.User
			var prior []SAMLRevocationWork
			switch mode {
			case "unbound", "not verified":
				if mode == "unbound" {
					p.in.Cookie = "fixture"
				} else {
					p.in.SAMLResponse = "fixture"
				}
				state, code, suffix = store.FlowPending, "", 0
			case "missing groups":
				code = entraid.GroupsMissing
			case "overage":
				code = entraid.GroupOverage
			case "no assignment":
				code = entraid.NoRole
			case "pending current":
				p.plan.Pending = []SAMLCellGeneration{p.plan.Cells[1].SAMLCellGeneration}
			case "pending missing":
				p.plan.Pending = []SAMLCellGeneration{{p.platformID, splitMissing, 4}}
			case "history":
				other := p.oldGuestFor(t, splitOtherGroup)
				accessOK(t, store.SetUserDisabled(ctx, p.service.DB.SQL(), other.ID, true))
				c := p.splitSAMLFixture.checked(t, samldouble.Login{ObjectID: other.IDPSubject, Groups: []string{accessGroup}})
				if reason, _ := ProblemCode(c.run(t)); reason != entraid.AccountDisabled {
					t.Fatal("missing historical refusal")
				}
				p.plan.PlatformHead, prior = samlReceiptWork(t, p.service, p.platformID)
				if len(prior) != 2 {
					t.Fatal("missing prior work")
				}
				state, code, suffix = store.FlowExchanging, "", 0
			case "receipt without intent":
				accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: SAMLRevocationReceiptAction, Outcome: "observed"}))
				h, err := p.service.Audit.Head(ctx)
				accessOK(t, err)
				p.plan.PlatformHead = h
			case "existing", "existing without binding", "blocked":
				u = p.oldGuest(t)
				p.outstanding(t, u)
				if mode == "existing without binding" {
					p.plan.CheckJournal = nil
				}
				if mode == "blocked" {
					accessOK(t, store.SetUserDisabled(ctx, p.service.DB.SQL(), u.ID, true))
					code = entraid.AccountDisabled
				}
				suffix = 3
			}
			if u.ID == "" {
				p.refuse(t)
			} else {
				if out, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan); err != store.ErrConflict || out != (SAMLGuestPreparation{}) {
					t.Fatal("existing account accepted as first guest")
				}
				p.checkOutstanding(t, u, 0)
			}
			if len(p.bindings) != 0 {
				t.Fatal("checked absence for an ineligible account")
			}
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, state, code)
			p.decisionRows(t, p.plan.PlatformHead, suffix)
			_, work := samlReceiptWork(t, p.service, p.platformID)
			if u.ID != "" {
				if len(work) != 2 || work[0].Intent.UserID != u.ID || work[1].Intent.UserID != u.ID {
					t.Fatal("lost existing account's obligations")
				}
			} else if !slices.Equal(work, prior) {
				t.Fatal("changed prior obligations")
			}
		})
	}
}

func (p *guestPrepareFixture) refuse(t *testing.T) {
	t.Helper()
	if out, err := p.fed.PrepareSAMLGuest(t.Context(), p.in, p.plan); !errors.Is(err, store.ErrConflict) || out != (SAMLGuestPreparation{}) {
		t.Fatal("preparation did not fail closed")
	}
	tx := samlReceiptSnapshot(t, p.service)
	if samlCount(t, tx, `SELECT (SELECT count(*) FROM users WHERE idp_subject=?) + (SELECT count(*) FROM sessions)
		+ (SELECT count(*) FROM platform_verified_groups)`, accessGuest) != 0 {
		t.Fatal("preparation left a guest, rights or session")
	}
}
