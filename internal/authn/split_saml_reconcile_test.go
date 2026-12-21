package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func reconcileExchange(t *testing.T, recordPreparing bool) (splitSAMLFixture, journalFixture, checkedSAML, audit.Head, SAMLReconcileExpectation) {
	t.Helper()
	a := store.SplitSAMLAccount{UserID: store.NewID("usr"), IDPTenant: accessDirectory,
		IDPSubject: accessGuest, State: store.SplitSAMLAccountEnabled}
	f := migrateSAMLFirstTenant(t, a, recordPreparing)
	cell, c, before := f.firstTenantExchange(t, a)
	if c.who.Tenant != a.IDPTenant || c.who.Subject != a.IDPSubject {
		t.Fatal("signed exchange did not match the migrated account")
	}
	return f, cell, c, before, SAMLReconcileExpectation{Account: a, PendingFlow: c.flow,
		Generation: SAMLCellGeneration{f.platformID, splitFirst, 1}}
}

func reconcileDecision(t *testing.T, f splitSAMLFixture, c checkedSAML, before audit.Head, e SAMLReconcileExpectation) SAMLReconcileExpectation {
	t.Helper()
	decision, err := c.decision(t)
	if err != errSAMLCellRights || decision.Guest != nil || len(decision.Deltas) != 1 || decision.Deltas[0].Change != samlAssigned {
		t.Fatal("expected existing account with an unreconciled assignment")
	}
	c.state(t, store.FlowFailed, entraid.Internal)
	rows := f.decisionRows(t, before, 2)
	pair := checkSAMLIntent(t, rows[0], e.Account.UserID, splitFirst, 1, "", "reconcile")
	e.Intent = SAMLRevocationIntent{SAMLCellGeneration: e.Generation, UserID: e.Account.UserID, Reason: SAMLRevokeReconcile,
		CorrelationID: pair, Hash: rows[0].Hash, Seq: before.Seq + 1}
	e.Head = audit.Head{Seq: before.Seq + 2, Rows: before.Rows + 2, Hash: rows[1].Hash}
	return e
}

func requireReconcileConflict(t *testing.T, ctx context.Context, tx *sql.Tx, e SAMLReconcileExpectation) {
	t.Helper()
	if CheckSAMLReconcileTx(ctx, tx, e) != store.ErrConflict {
		t.Fatal("expected neutral reconcile conflict")
	}
}

func TestSplitSAMLReconcileSnapshot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, cell, c, before, e := reconcileExchange(t, true)
	stale := samlReceiptSnapshot(t, f.service)
	accessOK(t, audit.CheckSnapshot(ctx, stale, before.Seq, before.Hash))
	e = reconcileDecision(t, f, c, before, e)
	requireReconcileConflict(t, ctx, stale, e)
	accessOK(t, stale.Rollback())
	writer, err := f.service.DB.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer writer.Rollback()
	requireReconcileConflict(t, ctx, writer, e)
	accessOK(t, writer.Rollback())
	tx := samlReceiptSnapshot(t, f.service)
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	requireReconcileConflict(t, nil, tx, e)
	requireReconcileConflict(t, stopped, tx, e)
	requireReconcileConflict(t, ctx, nil, e)
	if data, err := json.Marshal(e); err != nil || string(data) != "{}" {
		t.Fatal("internal reconcile pins must not be serialized")
	}
	for range 2 {
		accessOK(t, CheckSAMLReconcileTx(ctx, tx, e))
		rows, err := ReadSAMLRevocationReceiptsTx(ctx, tx, f.platformID, e.Head)
		accessOK(t, err)
		if len(rows) != 1 || rows[0].Work.Intent != e.Intent || rows[0].Observed || samlCount(t, tx, `SELECT total_changes()`) != 0 {
			t.Fatal("check changed the snapshot or completed an obligation")
		}
		if got, err := CheckSAMLRevocationBatchTx(ctx, tx, f.platformID, e.Head, []SAMLRevocationWork{rows[0].Work},
			[]store.SplitCellDirectoryBinding{{}}); got != nil || err != store.ErrConflict {
			t.Fatal("open work is not a blocked-account receipt")
		}
	}
	accessOK(t, tx.Rollback())
	requireReconcileConflict(t, ctx, tx, e)
	c.state(t, store.FlowFailed, entraid.Internal)
	f.decisionRows(t, before, 2)
	if samlCount(t, cell.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 || samlCount(t, f.service.DB.SQL(), `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("unexpected cell entry or session")
	}
	accessOK(t, f.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.after"}))
	later := samlReceiptSnapshot(t, f.service)
	accessOK(t, audit.CheckSnapshot(ctx, later, e.Head.Seq, e.Head.Hash))
	requireReconcileConflict(t, ctx, later, e)
	e.Head, err = f.service.Audit.Head(ctx)
	accessOK(t, err)
	requireReconcileConflict(t, ctx, later, e)
}

func TestSplitSAMLReconcilePins(t *testing.T) {
	t.Parallel()
	f, _, c, before, e := reconcileExchange(t, false)
	e = reconcileDecision(t, f, c, before, e)
	tx := samlReceiptSnapshot(t, f.service)
	accessOK(t, CheckSAMLReconcileTx(t.Context(), tx, e))
	for name, change := range map[string]func(*SAMLReconcileExpectation){
		"unknown":  func(x *SAMLReconcileExpectation) { x.Account.State = store.SplitSAMLAccountUnknown },
		"disabled": func(x *SAMLReconcileExpectation) { x.Account.State = store.SplitSAMLAccountDisabled },
		"id":       func(x *SAMLReconcileExpectation) { x.Account.UserID = f.root.ID },
		"provider": func(x *SAMLReconcileExpectation) { x.Account.IDPTenant = accessGroup },
		"subject":  func(x *SAMLReconcileExpectation) { x.Account.IDPSubject = accessGroup },
		"installation": func(x *SAMLReconcileExpectation) {
			x.Generation.PlatformInstanceID = store.NewID("inst")
			x.Intent.PlatformInstanceID = x.Generation.PlatformInstanceID
		},
		"tenant":          func(x *SAMLReconcileExpectation) { x.Generation.TenantID = splitSecond },
		"generation":      func(x *SAMLReconcileExpectation) { x.Generation.Generation++ },
		"rows":            func(x *SAMLReconcileExpectation) { x.Head.Rows++ },
		"head":            func(x *SAMLReconcileExpectation) { x.Head.Hash = x.Intent.Hash },
		"position":        func(x *SAMLReconcileExpectation) { x.Intent.Seq-- },
		"intent hash":     func(x *SAMLReconcileExpectation) { x.Intent.Hash = x.Head.Hash },
		"intent user":     func(x *SAMLReconcileExpectation) { x.Intent.UserID = f.root.ID },
		"correlation":     func(x *SAMLReconcileExpectation) { x.Intent.CorrelationID = store.NewID("pair") },
		"blocked":         func(x *SAMLReconcileExpectation) { x.Intent.Reason = SAMLRevokeBlocked },
		"retained":        func(x *SAMLReconcileExpectation) { x.Intent.PreviousRole = "viewer" },
		"no flow":         func(x *SAMLReconcileExpectation) { x.PendingFlow = store.SignInFlow{} },
		"another flow":    func(x *SAMLReconcileExpectation) { x.PendingFlow.ID = store.NewID("sfl") },
		"state digest":    func(x *SAMLReconcileExpectation) { x.PendingFlow.StateHash = digest("other") },
		"browser binding": func(x *SAMLReconcileExpectation) { x.PendingFlow.BindingHash = digest("other") },
		"already failed":  func(x *SAMLReconcileExpectation) { x.PendingFlow.State = store.FlowFailed },
		"problem":         func(x *SAMLReconcileExpectation) { x.PendingFlow.Problem = entraid.Internal },
		"credential":      func(x *SAMLReconcileExpectation) { x.PendingFlow.CredentialID = "saml:" + digest("other") },
		"expiry":          func(x *SAMLReconcileExpectation) { x.PendingFlow.Expires = x.PendingFlow.Expires.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			x := e
			change(&x)
			requireReconcileConflict(t, t.Context(), tx, x)
		})
	}
	accessOK(t, CheckSAMLReconcileTx(t.Context(), tx, e))
}

// Copy only the synthetic platform. Each case commits its own change before
// opening an independent reader; nothing mutates the shared signed fixture.
func reconcileJournalCopy(t *testing.T, f splitSAMLFixture) journalFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "platform.db")
	_, err := f.service.DB.SQL().ExecContext(t.Context(), "VACUUM INTO ?", path)
	accessOK(t, err)
	db, err := store.OpenExisting(t.Context(), path)
	accessOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return journalFixture{db, f.clk, audit.New(db, f.clk)}
}

func TestSplitSAMLReconcileState(t *testing.T) {
	t.Parallel()
	f, _, c, before, e := reconcileExchange(t, false)
	e = reconcileDecision(t, f, c, before, e)
	for name, statement := range map[string]string{
		"absent":       `DELETE FROM users WHERE id=?1`,
		"disabled":     `UPDATE users SET disabled=1 WHERE id=?1`,
		"retired":      `UPDATE users SET retired=1,disabled=1,idp_subject='',idp_tenant='' WHERE id=?1`,
		"detached":     `UPDATE users SET idp_subject='',idp_tenant='' WHERE id=?1`,
		"blob subject": `UPDATE users SET idp_subject=CAST(idp_subject AS BLOB) WHERE id=?1`,
		"ambiguous id": `INSERT INTO users(id,username,password_hash,role,created_ms) VALUES(CAST(?1 AS BLOB),'other','','viewer',1)`,
		"ambiguous pair": `INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject)
			SELECT 'other','other','','viewer',1,idp_tenant,CAST(idp_subject AS BLOB) FROM users WHERE id=?1`,
		"username":                `UPDATE users SET username='other' WHERE id=?1`,
		"login":                   `UPDATE users SET idp_login='earlier' WHERE id=?1`,
		"credential":              `UPDATE users SET password_hash='fixture' WHERE id=?1`,
		"name":                    `UPDATE users SET display_name='earlier' WHERE id=?1`,
		"verification":            `UPDATE users SET directory_verified_ms=created_ms WHERE id=?1`,
		"created after migration": `UPDATE users SET created_ms=(SELECT expires_ms FROM sign_in_flows) WHERE id=?1`,
		"viewer":                  `UPDATE users SET request_only=0 WHERE id=?1`,
		"admin":                   `UPDATE users SET role='admin' WHERE id=?1`,
		"team only":               `UPDATE users SET team_only=1 WHERE id=?1`,
		"tenant member":           `INSERT INTO tenant_members SELECT ?1,id,id,'viewer',created_ms FROM tenants`,
		"platform member":         `INSERT INTO tenant_members VALUES(?1,'platform',NULL,'admin',1)`,
		"platform facts":          `INSERT INTO platform_verified_groups SELECT ?1,source,kind,value,created_ms FROM tenant_role_mappings LIMIT 1`,
		"team facts":              `INSERT INTO verified_team_groups SELECT ?1,source,value FROM tenant_role_mappings LIMIT 1`,
		"direct team":             `INSERT INTO teams(id,name) VALUES('team','Team'); INSERT INTO team_member_sources VALUES('team','local',?1,'manage')`,
		"session": `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
			SELECT state_hash,?1,binding_hash,created_ms,expires_ms,created_ms FROM sign_in_flows`,
		"confirmation": `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,user_id,config_version,state,created_ms,expires_ms)
			VALUES('other','other','different','approval',?1,1,'confirmed',1,2)`,
		"approval": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms)
			SELECT 'other','standing','active',?1,created_ms,expires_ms FROM sign_in_flows`,
		"mcp":        `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms) VALUES('other',randomblob(32),'fixture',?1,?1,1)`,
		"preparing":  `UPDATE database_role SET preparing=1`,
		"suspended":  `UPDATE tenants SET state='suspended'`,
		"generation": `UPDATE tenants SET generation=generation+1`,
		"schema":     `UPDATE tenants SET schema_version=schema_version+1`,
		"other tenant": `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			SELECT 'tenant_000000000000000000000003','Other',0,state,generation,schema_version,created_ms,state_ms FROM tenants`,
		"inactive":            `UPDATE sign_in_settings SET active=0`,
		"settings changed":    `UPDATE sign_in_settings SET version=version+1`,
		"provider changed":    `UPDATE sign_in_settings SET tenant_id=?`,
		"certificate changed": `UPDATE sign_in_settings SET saml_signing_certificate=''`,
		"stale test":          `UPDATE sign_in_settings SET tested_subject=(SELECT idp_subject FROM users WHERE id=?1)`,
		"pruned":              `DELETE FROM sign_in_flows`,
		"pending":             `UPDATE sign_in_flows SET state='pending'`,
		"wrong refusal":       `UPDATE sign_in_flows SET problem='other'`,
		"result":              `UPDATE sign_in_flows SET result='other'`,
		"auth time":           `UPDATE sign_in_flows SET auth_time_ms=created_ms`,
		"binding":             `UPDATE sign_in_flows SET binding_hash=state_hash`,
		"blob binding":        `UPDATE sign_in_flows SET binding_hash=CAST(binding_hash AS BLOB)`,
		"second sign in": `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms)
			VALUES('other','other','different','sign_in',1,'failed',1,2)`,
	} {
		t.Run(name, func(t *testing.T) {
			s := reconcileJournalCopy(t, f)
			ctx := t.Context()
			baseline := samlDBSnapshot(t, s.DB)
			accessOK(t, CheckSAMLReconcileTx(ctx, baseline, e))
			accessOK(t, baseline.Rollback())
			var args []any
			if name == "provider changed" {
				args = []any{idfixture.UUID(19)}
			} else if strings.Contains(statement, "?1") {
				args = []any{e.Account.UserID}
			}
			result, err := s.DB.SQL().ExecContext(ctx, statement, args...)
			accessOK(t, err)
			n, err := result.RowsAffected()
			accessOK(t, err)
			if n != 1 {
				t.Fatal("drift fixture did not change exactly one row")
			}
			tx := samlDBSnapshot(t, s.DB)
			accessOK(t, audit.CheckSnapshot(ctx, tx, e.Head.Seq, e.Head.Hash))
			requireReconcileConflict(t, ctx, tx, e)
		})
	}
}

// Start from the real claimed exchange, before any decision. Append variants
// through the journal, never by changing committed history. Pin the actual
// head and intent even in the negative cases so a bad pin cannot explain them.
func TestSplitSAMLReconcileHistory(t *testing.T) {
	t.Parallel()
	f, _, _, _, original := reconcileExchange(t, false)
	for _, name := range []string{"control", "guest creation", "prior work", "blocked", "prior role", "intervening",
		"missing denial", "actor", "action", "object type", "other account", "success", "unavailable", "reason",
		"purpose", "method", "extra detail", "outside exchange"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := reconcileJournalCopy(t, f)
			e := original
			user := e.Account.UserID
			d := samlIntentDetail{CorrelationID: store.NewID("pair"), TenantID: splitFirst, Generation: 1, Reason: SAMLRevokeReconcile}
			intent := audit.Event{Actor: "system", Action: SAMLRevocationAction, ObjectType: "user", ObjectID: user, Outcome: "intended"}
			denial := audit.Event{Actor: "anonymous", Action: "session.sign_in", ObjectType: "user", ObjectID: user, Outcome: audit.OutcomeDenied,
				Detail: map[string]any{"cell": "unreconciled", "method": SourceDirectory, "for": PurposeSignIn, "reason": entraid.Internal}}
			switch name {
			case "guest creation":
				accessOK(t, s.Audit.Append(ctx, audit.Event{Actor: user, Action: "user.created", ObjectType: "user", ObjectID: user}))
			case "prior work":
				intent.Detail = d.fields()
				accessOK(t, s.Audit.Append(ctx, intent))
				d.CorrelationID = store.NewID("pair")
			case "blocked":
				d.Reason = SAMLRevokeBlocked
			case "prior role":
				d.PreviousRole = "operator"
			case "actor":
				denial.Actor = user
			case "action":
				denial.Action = "fixture.other"
			case "object type":
				denial.ObjectType = "tenant"
			case "other account":
				denial.ObjectID = f.root.ID
			case "success":
				denial.Outcome = audit.OutcomeOK
			case "unavailable":
				denial.Detail["cell"] = "unavailable"
			case "reason":
				denial.Detail["reason"] = entraid.AccountDisabled
			case "purpose":
				denial.Detail["for"] = "test"
			case "method":
				denial.Detail["method"] = "local"
			case "extra detail":
				denial.Detail["extra"] = true
			case "outside exchange":
				s.Audit = audit.New(s.DB, clock.NewFake(e.PendingFlow.Expires))
			}
			intent.Detail = d.fields()
			accessOK(t, s.Audit.Append(ctx, intent))
			h, err := s.Audit.Head(ctx)
			accessOK(t, err)
			e.Intent = SAMLRevocationIntent{SAMLCellGeneration: e.Generation, UserID: user, Reason: d.Reason, PreviousRole: d.PreviousRole,
				CorrelationID: d.CorrelationID, Seq: h.Seq, Hash: h.Hash}
			if name == "intervening" {
				accessOK(t, s.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.other"}))
			}
			accessOK(t, store.FinishSignInFlow(ctx, s.DB.SQL(), e.PendingFlow.ID, store.FlowFailed, entraid.Internal, time.Time{}))
			if name != "missing denial" {
				accessOK(t, s.Audit.Append(ctx, denial))
			}
			e.Head, err = s.Audit.Head(ctx)
			accessOK(t, err)
			tx := samlDBSnapshot(t, s.DB)
			rows, err := ReadSAMLRevocationReceiptsTx(ctx, tx, f.platformID, e.Head)
			accessOK(t, err)
			if len(rows) == 0 || rows[len(rows)-1].Work.Intent != e.Intent {
				t.Fatal("fixture did not produce the pinned historical intent")
			}
			if name == "control" {
				accessOK(t, CheckSAMLReconcileTx(ctx, tx, e))
			} else {
				requireReconcileConflict(t, ctx, tx, e)
			}
		})
	}
}
