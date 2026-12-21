package authn

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type reconcileCallback struct {
	splitSAMLFixture
	cell            journalFixture
	fed             Federation
	in              Callback
	plan            SAMLReconcilePlan
	before          audit.Head
	want            SAMLReconcileExpectation
	evidence, opens int
	reader          *store.DB
	journals        map[string]audit.TenantJournal
	gateOpen        bool
	readyCalls      int
}

func newReconcileCallback(t *testing.T, login samldouble.Login) *reconcileCallback {
	t.Helper()
	a := store.SplitSAMLAccount{UserID: store.NewID("usr"), IDPTenant: accessDirectory,
		IDPSubject: accessGuest, State: store.SplitSAMLAccountEnabled}
	p := &reconcileCallback{splitSAMLFixture: migrateSAMLFirstTenant(t, a, true)}
	p.cell = p.activateFirstTenant(t)
	return p.startExchange(t, a, login)
}

func (p *reconcileCallback) startExchange(t *testing.T, a store.SplitSAMLAccount, login samldouble.Login) *reconcileCallback {
	t.Helper()
	p.want.Account, p.want.Generation = a, SAMLCellGeneration{p.platformID, splitFirst, 1}
	// Leave room for a distinct, chronologically valid registry timestamp.
	p.clk.Advance(time.Second)
	p.fed, p.want.PendingFlow, p.in = p.pendingSAML(t, login)
	before, err := p.service.Audit.Head(t.Context())
	accessOK(t, err)
	p.before = before
	row, err := store.GetTenant(t.Context(), p.service.DB.SQL(), splitFirst)
	accessOK(t, err)
	want := SAMLRevocationTarget{SAMLCellGeneration: p.want.Generation, Default: true, State: SAMLTargetActive,
		SchemaVersion: row.SchemaVersion, StateSince: row.StateSince}
	cellDB, journal := p.cell.DB, p.cell.Audit
	p.journals = map[string]audit.TenantJournal{
		splitFirst: {Writer: journal, Generation: 1, Default: true, Ready: func() bool {
			p.readyCalls++
			return p.gateOpen
		}},
	}
	p.service.Audit.BindTenantJournals(p.journals)
	p.plan = SAMLReconcilePlan{Account: a, Generation: p.want.Generation, CellDB: cellDB, CellAudit: journal}
	p.plan.CheckJournal = func(ctx context.Context, target SAMLRevocationTarget, db *store.DB, writer *audit.Writer) error {
		j, ok := p.journals[target.TenantID]
		if ctx.Err() != nil || p.gateOpen || target != want || !ok || j.Generation != target.Generation || j.Default != target.Default ||
			j.Writer != writer || db != cellDB || writer != journal || p.cell.DB != db || p.cell.Audit != writer {
			return store.ErrConflict
		}
		return nil
	}
	p.plan.CommittedEvidence = func(ctx context.Context) (audit.Head, SAMLRevocationIntent, error) {
		p.evidence++
		if p.evidence != 1 || p.opens != 0 {
			t.Fatal("unexpected evidence order or retry")
		}
		// A separate pool must already see the complete committed suffix.
		rows := p.decisionRows(t, before, 2)
		pair := checkSAMLIntent(t, rows[0], a.UserID, splitFirst, 1, "", "reconcile")
		p.want.Head = audit.Head{Seq: before.Seq + 2, Rows: before.Rows + 2, Hash: rows[1].Hash}
		p.want.Intent = SAMLRevocationIntent{SAMLCellGeneration: p.want.Generation, UserID: a.UserID,
			Reason: SAMLRevokeReconcile, CorrelationID: pair, Hash: rows[0].Hash, Seq: before.Seq + 1}
		return p.want.Head, p.want.Intent, nil
	}
	p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
		p.opens++
		if p.evidence != 1 || p.opens != 1 {
			t.Fatal("unexpected reader order or retry")
		}
		reader, err := store.OpenReadOnly(ctx, p.service.DB.Path())
		accessOK(t, err)
		p.reader = reader
		return reader, nil
	}
	return p
}

func (p *reconcileCallback) check(t *testing.T, state, problem string, events, evidence, opens int) {
	t.Helper()
	ctx := t.Context()
	if p.evidence != evidence || p.opens != opens || (p.reader != nil && p.reader.SQL().PingContext(ctx) == nil) {
		t.Fatal("unexpected callbacks or unclosed reader")
	}
	q := p.service.DB.SQL()
	got, err := store.GetSignInFlow(ctx, q, p.want.PendingFlow.ID)
	accessOK(t, err)
	want := p.want.PendingFlow
	want.State, want.Problem = state, problem
	if got != want || samlCount(t, q, `SELECT count(*) FROM users`) != 2 ||
		samlCount(t, q, `SELECT count(*) FROM sessions`) != 0 || samlCount(t, q, `SELECT count(*) FROM platform_verified_groups`) != 0 ||
		samlCount(t, q, `SELECT count(*) FROM tenant_members WHERE user_id=?`, p.want.Account.UserID) != 0 ||
		samlCount(t, p.cell.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 {
		t.Fatal("unexpected exchange, account, authority, session or cell entry")
	}
	p.decisionRows(t, p.before, events)
}

func TestSplitSAMLReconcileExchange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	p := newReconcileCallback(t, samldouble.Login{Name: "Current", Groups: []string{accessGroup}})
	if data, err := json.Marshal(p.plan); err != nil || string(data) != "{}" {
		t.Fatal("plan became serializable")
	}
	p.check(t, store.FlowPending, "", 0, 0, 0)
	if p.fed.DenySAMLReconcile(ctx, p.in, p.plan) != nil {
		t.Fatal("signed first-tenant refusal not confirmed")
	}
	p.check(t, store.FlowFailed, entraid.Internal, 2, 1, 1)
	tx := samlReceiptSnapshot(t, p.service)
	accessOK(t, CheckSAMLReconcileTx(ctx, tx, p.want))
	accessOK(t, tx.Rollback())
	// An accidental second submission cannot claim, record or confirm again.
	if p.fed.DenySAMLReconcile(ctx, p.in, p.plan) != store.ErrConflict {
		t.Fatal("accepted already consumed exchange")
	}
	p.check(t, store.FlowFailed, entraid.Internal, 2, 1, 1)
}

func TestSplitSAMLReconcileExchangeWriter(t *testing.T) {
	t.Parallel()
	fresh := reconcileCases(t)
	for _, mode := range []string{"account", "missing account", "installation", "tenant", "changed generation", "denial rollback", "claim drift",
		"disabled", "previous session", "unavailable", "disabled offline", "previous session offline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := fresh(t, samldouble.Login{Groups: []string{accessGroup}})
			q := p.service.DB.SQL()
			state, problem, events := store.FlowExchanging, "", 0
			var err error
			switch mode {
			case "account":
				p.plan.Account.UserID = store.NewID("usr")
			case "missing account":
				_, err = q.ExecContext(ctx, `UPDATE users SET idp_subject='',idp_tenant='' WHERE id=?`, p.want.Account.UserID)
			case "installation":
				p.plan.Generation.PlatformInstanceID = store.NewID("inst")
			case "tenant":
				p.plan.Generation.TenantID = splitSecond
			case "changed generation":
				_, err = q.ExecContext(ctx, `UPDATE tenants SET generation=2`)
			case "denial rollback":
				_, err = q.ExecContext(ctx, `CREATE TRIGGER fail_denial BEFORE INSERT ON audit_log WHEN NEW.action='session.sign_in'
					BEGIN SELECT RAISE(ABORT,'fixture failure'); END`)
			case "claim drift":
				_, err = q.ExecContext(ctx, `CREATE TRIGGER claim_drift AFTER UPDATE ON sign_in_flows WHEN NEW.state='exchanging'
					BEGIN UPDATE sign_in_flows SET binding_hash=state_hash WHERE id=NEW.id; END`)
				p.want.PendingFlow.BindingHash = p.want.PendingFlow.StateHash
			case "disabled", "disabled offline":
				_, err = q.ExecContext(ctx, `UPDATE users SET disabled=1 WHERE id=?`, p.want.Account.UserID)
				state, problem, events = store.FlowFailed, entraid.AccountDisabled, 2
			case "previous session", "previous session offline":
				_, err = q.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
					SELECT state_hash,?,binding_hash,created_ms,expires_ms,created_ms FROM sign_in_flows`, p.want.Account.UserID)
				state, problem, events = store.FlowFailed, entraid.Internal, 2
			}
			accessOK(t, err)
			if mode == "unavailable" || mode == "disabled offline" || mode == "previous session offline" {
				// The maintenance check and ordinary admission see the same loss.
				delete(p.journals, splitFirst)
			}
			if p.fed.DenySAMLReconcile(ctx, p.in, p.plan) != store.ErrConflict || p.readyCalls != 0 {
				t.Fatal("unexpected writer confirmation or ordinary admission check")
			}
			p.check(t, state, problem, events, 0, 0)
			if mode == "disabled" || mode == "disabled offline" {
				rows := p.decisionRows(t, p.before, 2)
				checkSAMLIntent(t, rows[0], p.want.Account.UserID, splitFirst, 1, "", "account_blocked")
			}
		})
	}
}

func TestSplitSAMLReconcileExchangeConfirmation(t *testing.T) {
	t.Parallel()
	fresh := reconcileCases(t)
	for _, tc := range []struct {
		mode      string
		wantOpens int
	}{
		{"evidence error", 0}, {"head", 0}, {"intent hash", 0}, {"cancel evidence", 0}, {"service changed", 0},
		{"correlation", 1}, {"nil reader", 1}, {"live pool", 1}, {"open error", 1}, {"other file", 1}, {"writable", 1},
		{"cell pool", 1}, {"rebound pool", 1}, {"cancel reader", 1}, {"entity changed", 1}, {"original flow changed", 1}, {"another sign-in", 1},
	} {
		mode := tc.mode
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := fresh(t, samldouble.Login{Groups: []string{accessGroup}})
			evidence, open := p.plan.CommittedEvidence, p.plan.OpenPlatformReader
			p.plan.CommittedEvidence = func(ctx context.Context) (audit.Head, SAMLRevocationIntent, error) {
				h, i, err := evidence(ctx)
				switch mode {
				case "evidence error":
					err = errors.New("fixture evidence unavailable")
				case "head":
					h.Hash = p.before.Hash
				case "intent hash":
					i.Hash = p.before.Hash
				case "cancel evidence":
					cancel()
				case "service changed":
					p.fed.Service = p.cell.service()
				case "correlation":
					i.CorrelationID = store.NewID("pair")
				}
				return h, i, err
			}
			p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				switch mode {
				case "nil reader":
					p.opens++
					return nil, nil
				case "live pool":
					p.opens++
					return p.service.DB, nil
				case "cell pool", "rebound pool":
					p.opens++
					if mode == "rebound pool" {
						p.fed.Service = p.cell.service()
					}
					return p.cell.DB, nil
				case "other file":
					p.opens++
					var err error
					p.reader, err = store.OpenReadOnly(ctx, p.cell.DB.Path())
					accessOK(t, err)
					return p.reader, nil
				}
				r, err := open(ctx)
				switch mode {
				case "open error":
					return r, errors.New("fixture partial open")
				case "writable":
					_, err = r.SQL().ExecContext(ctx, `PRAGMA query_only=OFF`)
				case "cancel reader":
					cancel()
				case "entity changed":
					_, err = p.service.DB.SQL().ExecContext(ctx, `UPDATE sign_in_settings SET saml_entity_id='other'`)
				case "original flow changed":
					_, err = p.service.DB.SQL().ExecContext(ctx, `UPDATE sign_in_flows SET binding_hash=state_hash`)
				case "another sign-in":
					_, err = p.fed.StartSignIn(ctx)
				}
				accessOK(t, err)
				return r, nil
			}
			if p.fed.DenySAMLReconcile(ctx, p.in, p.plan) != store.ErrConflict {
				t.Fatal("unconfirmed denial returned success or a non-neutral error")
			}
			if mode == "original flow changed" {
				tx := samlReceiptSnapshot(t, p.service)
				requireReconcileConflict(t, t.Context(), tx, p.want)
				// A substituted pending row would match this snapshot. Only the
				// callback owner knows which browser binding was actually checked.
				p.want.PendingFlow.BindingHash = p.want.PendingFlow.StateHash
				accessOK(t, CheckSAMLReconcileTx(t.Context(), tx, p.want))
				accessOK(t, tx.Rollback())
			}
			p.check(t, store.FlowFailed, entraid.Internal, 2, 1, tc.wantOpens)
		})
	}
}

func TestSplitSAMLReconcileExchangeInput(t *testing.T) {
	t.Parallel()
	fresh := reconcileCases(t)
	for _, mode := range []string{"cookie", "state", "mixed", "invalid response", "different signer", "other request",
		"signed other subject", "provider", "disabled expectation", "generation", "missing evidence", "missing reader", "expired"} {
		t.Run(mode, func(t *testing.T) {
			login := samldouble.Login{Groups: []string{accessGroup}}
			if mode == "signed other subject" {
				login.ObjectID = splitOtherGroup
			}
			p := fresh(t, login)
			switch mode {
			case "cookie":
				p.in.Cookie = store.NewID("other")
			case "state":
				p.in.State = store.NewID("other")
			case "mixed":
				p.in.Code = "other"
			case "invalid response":
				p.in.SAMLResponse = "invalid"
			case "other request":
				_, _, other := p.pendingSAML(t, login)
				p.in.SAMLResponse = other.SAMLResponse
			case "different signer":
				p.idp = samldouble.New(t, accessDirectory, p.clk.Now())
				p.fed, p.want.PendingFlow, p.in = p.pendingSAML(t, login)
			case "provider":
				p.plan.Account.IDPTenant = splitOtherGroup
			case "disabled expectation":
				p.plan.Account.State = store.SplitSAMLAccountDisabled
			case "generation":
				p.plan.Generation.Generation++
			case "missing evidence":
				p.plan.CommittedEvidence = nil
			case "missing reader":
				p.plan.OpenPlatformReader = nil
			case "expired":
				p.clk.Advance(SignInFlowLifetime)
			}
			if p.fed.DenySAMLReconcile(t.Context(), p.in, p.plan) != store.ErrConflict {
				t.Fatal("unexpected callback result")
			}
			p.check(t, store.FlowPending, "", 0, 0, 0)
		})
	}
}
