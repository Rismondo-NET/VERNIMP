package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// Pin independent inputs before the real browser-bound callback. No read of
// the resulting user, snapshot, failed exchange or audit details supplies them.
func guestHandoffInputs(t *testing.T, second bool) (*guestPrepareFixture, SAMLGuestHandoffExpectation) {
	t.Helper()
	group, name := accessGroup, ""
	if second {
		group, name = splitOtherGroup, "Second fixture"
	}
	login := samldouble.Login{Groups: []string{group}, Name: name, SignBoth: true}
	if !second {
		login.Roles = []string{"Fixture.Unmapped"}
	}
	p := newGuestPrepare(t, login)
	if second {
		p.lossMapping(t, splitSecond, group, authz.Viewer)
	}
	e := SAMLGuestHandoffExpectation{Before: p.plan.PlatformHead, PendingFlow: p.flow, IDPTenant: accessDirectory,
		IDPSubject: accessGuest, Name: name, EntityID: "https://console.example.test",
		Claims: []store.DirectoryClaim{{Source: SourceDirectory, Kind: "group", Value: group}}}
	if !second {
		e.Claims = append(e.Claims, store.DirectoryClaim{Source: SourceDirectory, Kind: "app_role", Value: "Fixture.Unmapped"})
	}
	accessOK(t, p.service.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		var err error
		e.Targets, err = SAMLRevocationTargetsTx(t.Context(), tx, p.platformID, nil)
		if err != nil {
			return err
		}
		e.Mappings, err = store.AllRoleMappings(t.Context(), tx)
		return err
	}))
	return p, e
}

func guestHandoffCommit(t *testing.T, p *guestPrepareFixture, e SAMLGuestHandoffExpectation, n int, role authz.Role) SAMLGuestHandoffExpectation {
	t.Helper()
	expected := p.projection(t, n, role)
	h, err := p.fed.PrepareSAMLGuestHandoff(t.Context(), p.in, p.plan, expected)
	accessOK(t, err)
	head, err := p.service.Audit.Head(t.Context())
	accessOK(t, err)
	if h.PlatformHead != head || h.CellHead != p.plan.Cells[n].Head || h.Projection != expected || h.UserID != p.bindings[n].UserID {
		t.Fatal("independent handoff pins differ")
	}
	e.Handoff, e.Now = h, p.clk.Now()
	return e
}

func rejectGuestHandoff(t *testing.T, ctx context.Context, tx *sql.Tx, e SAMLGuestHandoffExpectation) {
	t.Helper()
	if CheckSAMLGuestHandoffTx(ctx, tx, e) != store.ErrConflict {
		t.Fatal("expected neutral handoff conflict")
	}
}

func TestSplitSAMLGuestHandoffRead(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"default", "nondefault"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p, e := guestHandoffInputs(t, mode == "nondefault")
			stale := samlReceiptSnapshot(t, p.service)
			accessOK(t, audit.CheckSnapshot(ctx, stale, e.Before.Seq, e.Before.Hash))
			if mode == "nondefault" {
				e = guestHandoffCommit(t, p, e, 1, authz.Viewer)
			} else {
				e = guestHandoffCommit(t, p, e, 0, authz.Operator)
			}
			rejectGuestHandoff(t, ctx, stale, e)
			accessOK(t, stale.Rollback())
			writer, err := p.service.DB.SQL().BeginTx(ctx, nil)
			accessOK(t, err)
			defer writer.Rollback()
			rejectGuestHandoff(t, ctx, writer, e)
			accessOK(t, writer.Rollback())
			tx := samlReceiptSnapshot(t, p.service)
			stopped, cancel := context.WithCancel(ctx)
			cancel()
			rejectGuestHandoff(t, stopped, tx, e)
			rejectGuestHandoff(t, nil, tx, e)
			rejectGuestHandoff(t, ctx, nil, e)
			if raw, err := json.Marshal(e); err != nil || string(raw) != "{}" {
				t.Fatal("operational input serialized")
			}
			for range 2 {
				accessOK(t, CheckSAMLGuestHandoffTx(ctx, tx, e))
				if samlCount(t, tx, `SELECT total_changes()`) != 0 {
					t.Fatal("reader wrote to the platform")
				}
			}
			accessOK(t, tx.Rollback())
			rejectGuestHandoff(t, ctx, tx, e)
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			p.decisionRows(t, e.Handoff.PlatformHead, 0)
			p.noGuestEntry(t)
			for _, c := range p.plan.Cells {
				h, err := c.Audit.Head(ctx)
				if err != nil || h != c.Head || samlCount(t, c.DB.SQL(), `SELECT count(*) FROM users`) != 0 {
					t.Fatal("reader changed a cell")
				}
			}
			accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.after"}))
			later := samlReceiptSnapshot(t, p.service)
			accessOK(t, audit.CheckSnapshot(ctx, later, e.Handoff.PlatformHead.Seq, e.Handoff.PlatformHead.Hash))
			rejectGuestHandoff(t, ctx, later, e)
		})
	}
}

func TestSplitSAMLGuestHandoffReadPins(t *testing.T) {
	t.Parallel()
	p, e := guestHandoffInputs(t, false)
	e = guestHandoffCommit(t, p, e, 0, authz.Operator)
	tx := samlReceiptSnapshot(t, p.service)
	accessOK(t, CheckSAMLGuestHandoffTx(t.Context(), tx, e))
	for name, change := range map[string]func(*SAMLGuestHandoffExpectation){
		"user":                    func(x *SAMLGuestHandoffExpectation) { x.Handoff.UserID = p.root.ID },
		"subject":                 func(x *SAMLGuestHandoffExpectation) { x.IDPSubject = splitOtherGroup },
		"provider":                func(x *SAMLGuestHandoffExpectation) { x.IDPTenant = splitOtherGroup },
		"name":                    func(x *SAMLGuestHandoffExpectation) { x.Name = "Different" },
		"entity":                  func(x *SAMLGuestHandoffExpectation) { x.EntityID += "/other" },
		"no claims":               func(x *SAMLGuestHandoffExpectation) { x.Claims = nil },
		"missing unmapped role":   func(x *SAMLGuestHandoffExpectation) { x.Claims = x.Claims[:1] },
		"different unmapped role": func(x *SAMLGuestHandoffExpectation) { x.Claims[1].Value += ".Other" },
		"mapping order":           func(x *SAMLGuestHandoffExpectation) { slices.Reverse(x.Mappings) },
		"target order":            func(x *SAMLGuestHandoffExpectation) { slices.Reverse(x.Targets) },
		"duplicate claim":         func(x *SAMLGuestHandoffExpectation) { x.Claims = append(x.Claims, x.Claims[0]) },
		"extra unmapped claim": func(x *SAMLGuestHandoffExpectation) {
			x.Claims = append(x.Claims, store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: splitOtherGroup})
		},
		"missing mapping":       func(x *SAMLGuestHandoffExpectation) { x.Mappings = nil },
		"mapping metadata":      func(x *SAMLGuestHandoffExpectation) { x.Mappings[0].DisplayName += "!" },
		"missing unassigned":    func(x *SAMLGuestHandoffExpectation) { x.Targets = x.Targets[:1] },
		"duplicate target":      func(x *SAMLGuestHandoffExpectation) { x.Targets[1] = x.Targets[0] },
		"unassigned generation": func(x *SAMLGuestHandoffExpectation) { x.Targets[1].Generation++ },
		"pending": func(x *SAMLGuestHandoffExpectation) {
			x.Pending = []SAMLCellGeneration{x.Targets[1].SAMLCellGeneration}
		},
		"expired":       func(x *SAMLGuestHandoffExpectation) { x.Now = x.PendingFlow.Expires },
		"before event":  func(x *SAMLGuestHandoffExpectation) { x.Now = x.Now.Add(-time.Millisecond) },
		"claimed":       func(x *SAMLGuestHandoffExpectation) { x.PendingFlow.State = store.FlowExchanging },
		"binding":       func(x *SAMLGuestHandoffExpectation) { x.PendingFlow.BindingHash = digest("other") },
		"credential":    func(x *SAMLGuestHandoffExpectation) { x.PendingFlow.CredentialID = "saml:" + digest("other") },
		"prefix hash":   func(x *SAMLGuestHandoffExpectation) { x.Before.Hash = digest("other") },
		"prefix rows":   func(x *SAMLGuestHandoffExpectation) { x.Before.Rows++ },
		"prefix length": func(x *SAMLGuestHandoffExpectation) { x.Before.Seq++; x.Before.Rows++ },
		"head":          func(x *SAMLGuestHandoffExpectation) { x.Handoff.PlatformHead.Hash = digest("other") },
		"rows":          func(x *SAMLGuestHandoffExpectation) { x.Handoff.PlatformHead.Rows++ },
		"cell head":     func(x *SAMLGuestHandoffExpectation) { x.Handoff.CellHead = p.plan.Cells[1].Head },
		"cell count":    func(x *SAMLGuestHandoffExpectation) { x.Handoff.CellHead.Rows++ },
		"cell instance": func(x *SAMLGuestHandoffExpectation) {
			x.Handoff.Projection.CellInstanceID = p.plan.Cells[1].CellInstanceID
		},
		"role":       func(x *SAMLGuestHandoffExpectation) { x.Handoff.Projection.Role = authz.Admin },
		"target":     func(x *SAMLGuestHandoffExpectation) { x.Handoff.Projection.Target = x.Targets[1] },
		"default":    func(x *SAMLGuestHandoffExpectation) { x.Handoff.Projection.Target.Default = false },
		"timestamp":  func(x *SAMLGuestHandoffExpectation) { x.Handoff.Projection.Target.StateSince = x.Now },
		"generation": func(x *SAMLGuestHandoffExpectation) { x.Handoff.Projection.Target.Generation++ },
		"installation": func(x *SAMLGuestHandoffExpectation) {
			x.Handoff.Projection.Target.PlatformInstanceID = store.NewID("inst")
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := e
			x.Targets, x.Mappings, x.Claims = slices.Clone(e.Targets), slices.Clone(e.Mappings), slices.Clone(e.Claims)
			change(&x)
			rejectGuestHandoff(t, t.Context(), tx, x)
		})
	}
	accessOK(t, CheckSAMLGuestHandoffTx(t.Context(), tx, e))
}

// Branch a single genuinely claimed exchange before its decision. Append each
// variant with a real writer, including a valid control with distinct clock
// readings. Pin the actual prefix and end even for semantically wrong events.
func TestSplitSAMLGuestHandoffReadHistory(t *testing.T) {
	t.Parallel()
	p, original := guestHandoffInputs(t, false)
	x, err := p.fed.claimSplitSAML(t.Context(), p.in, nil)
	accessOK(t, err)
	if x.flow != original.PendingFlow || x.who.Subject != original.IDPSubject || x.who.Tenant != original.IDPTenant {
		t.Fatal("unexpected exchange")
	}
	user := samlGuestUser(x.who, store.NewID("usr"), string(authz.Operator))
	user.Created = p.clk.Now()
	original.Handoff = SAMLGuestHandoff{UserID: user.ID, Projection: p.projection(t, 0, authz.Operator), CellHead: p.plan.Cells[0].Head}
	for _, name := range []string{"control", "prior user", "prior handoff", "other open work", "creation actor", "creation role",
		"denial actor", "account denial", "success", "different refusal", "extra denial field", "wrong order", "other action",
		"other user", "completed", "extra field", "wrong cell", "wrong role", "wrong version", "missing field", "backdated"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := reconcileJournalCopy(t, p.splitSAMLFixture)
			clk := clock.NewFake(user.Created)
			w := audit.New(s.DB, clk)
			e := original
			creation := audit.Event{Actor: user.ID, Action: "user.created", ObjectType: "user", ObjectID: user.ID, Outcome: audit.OutcomeOK,
				Detail: map[string]any{"by": SourceDirectory, "role": user.Role}}
			denial := audit.Event{Actor: "anonymous", Action: "session.sign_in", Outcome: audit.OutcomeDenied,
				Detail: map[string]any{"method": SourceDirectory, "for": PurposeSignIn, "reason": entraid.Internal, "cell": "unreconciled"}}
			marker := e.Handoff.event(e.PendingFlow.ConfigVersion)
			switch name {
			case "prior user":
				accessOK(t, w.Append(ctx, creation))
			case "prior handoff":
				previous := marker
				previous.ObjectID = store.NewID("usr")
				accessOK(t, w.Append(ctx, previous))
			case "other open work":
				d := samlIntentDetail{CorrelationID: store.NewID("pair"), TenantID: splitSecond, Generation: 1, Reason: SAMLRevokeReconcile}
				accessOK(t, w.Append(ctx, audit.Event{Actor: "system", Action: SAMLRevocationAction, ObjectType: "user", ObjectID: store.NewID("usr"), Outcome: "intended", Detail: d.fields()}))
			case "creation actor":
				creation.Actor = "system"
			case "creation role":
				creation.Detail["role"] = "viewer"
			case "denial actor":
				denial.Actor = user.ID
			case "account denial":
				denial.ObjectType, denial.ObjectID = "user", user.ID
			case "success":
				denial.Outcome = audit.OutcomeOK
			case "different refusal":
				denial.Detail["cell"] = "unavailable"
			case "extra denial field":
				denial.Detail["extra"] = true
			case "wrong order":
				denial, marker = marker, denial
			case "other action":
				marker.Action = "fixture.other"
			case "other user":
				marker.ObjectID = p.root.ID
			case "completed":
				marker.Outcome = "completed"
			case "extra field":
				marker.Detail["extra"] = true
			case "wrong cell":
				marker.Detail["cellInstanceId"] = p.plan.Cells[1].CellInstanceID
			case "wrong role":
				marker.Detail["role"] = "admin"
			case "wrong version":
				marker.Detail["configVersion"] = e.PendingFlow.ConfigVersion + 1
			case "missing field":
				delete(marker.Detail, "default")
			}
			var err error
			e.Before, err = w.Head(ctx)
			accessOK(t, err)
			accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
				if err := store.CreateUser(ctx, tx, user); err != nil {
					return err
				}
				clk.Advance(time.Millisecond)
				if err := w.AppendTx(ctx, tx, creation); err != nil {
					return err
				}
				clk.Advance(time.Millisecond)
				if err := store.ReplacePlatformVerifiedGroups(ctx, tx, user.ID, e.Claims, clk.Now()); err != nil {
					return err
				}
				if err := store.FinishSignInFlow(ctx, tx, e.PendingFlow.ID, store.FlowFailed, entraid.Internal, time.Time{}); err != nil {
					return err
				}
				clk.Advance(time.Millisecond)
				return w.AppendTx(ctx, tx, denial)
			}))
			clk.Advance(time.Millisecond)
			e.Now = clk.Now()
			if name == "backdated" {
				w = audit.New(s.DB, clock.NewFake(user.Created))
			}
			accessOK(t, w.Append(ctx, marker))
			e.Handoff.PlatformHead, err = w.Head(ctx)
			accessOK(t, err)
			tx := samlDBSnapshot(t, s.DB)
			work, err := ReadSAMLRevocationReceiptsTx(ctx, tx, p.platformID, e.Handoff.PlatformHead)
			accessOK(t, err)
			if e.Handoff.PlatformHead.Seq != e.Before.Seq+3 || (len(work) != 0) != (name == "other open work") {
				t.Fatal("unexpected history shape")
			}
			if name == "control" {
				accessOK(t, CheckSAMLGuestHandoffTx(ctx, tx, e))
			} else {
				rejectGuestHandoff(t, ctx, tx, e)
			}
		})
	}
}

func TestSplitSAMLGuestHandoffReadState(t *testing.T) {
	t.Parallel()
	p, e := guestHandoffInputs(t, true)
	e = guestHandoffCommit(t, p, e, 1, authz.Viewer)
	for name, stmt := range map[string]string{
		"disabled":          `UPDATE users SET disabled=1 WHERE id=?1`,
		"ambiguous pair":    `INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject) SELECT 'other','other','','viewer',1,idp_tenant,CAST(idp_subject AS BLOB) FROM users WHERE id=?1`,
		"username":          `UPDATE users SET username='different' WHERE id=?1`,
		"display":           `UPDATE users SET display_name='different' WHERE id=?1`,
		"wrong placeholder": `UPDATE users SET request_only=0 WHERE id=?1`,
		"hidden role":       `UPDATE users SET role='admin' WHERE id=?1`,
		"created":           `UPDATE users SET created_ms=created_ms+1 WHERE id=?1`,
		"verification":      `UPDATE platform_verified_groups SET verified_ms=verified_ms-1 WHERE user_id=?1`,
		"extra fact":        `INSERT INTO platform_verified_groups SELECT user_id,source,'app_role','Fixture.Read',verified_ms FROM platform_verified_groups WHERE user_id=?1`,
		"fact type":         `UPDATE platform_verified_groups SET kind='app_role' WHERE user_id=?1`,
		"session":           `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) SELECT state_hash,?1,binding_hash,created_ms,expires_ms,created_ms FROM sign_in_flows`,
		"approval":          `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) SELECT 'fixture','standing','active',?1,created_ms,expires_ms FROM sign_in_flows`,
		"membership":        `INSERT INTO tenant_members VALUES(?1,'platform',NULL,'admin',1)`,
		"direct team":       `INSERT INTO teams(id,name) VALUES('team','Team'); INSERT INTO team_member_sources VALUES('team','local',?1,'manage')`,
		"confirmation": `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,user_id,config_version,state,created_ms,expires_ms)
			VALUES('other','other','different','approval',?1,1,'confirmed',1,2)`,
		"directory verification": `UPDATE users SET directory_verified_ms=created_ms WHERE id=?1`,
		"team only":              `UPDATE users SET team_only=1 WHERE id=?1`,
		"flow outcome":           `UPDATE sign_in_flows SET problem='other'`,
		"prior test":             `UPDATE sign_in_settings SET tested_subject=(SELECT idp_subject FROM users WHERE id=?1)`,
		"team":                   `INSERT INTO verified_team_groups SELECT ?1,source,value FROM tenant_role_mappings LIMIT 1`,
		"mcp":                    `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms) VALUES('other',randomblob(32),'fixture',?1,?1,1)`,
		"another exchange":       `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms) VALUES('other','other','different','sign_in',1,'pending',1,2)`,
		"flow state":             `UPDATE sign_in_flows SET state='pending'`,
		"blob result":            `UPDATE sign_in_flows SET result=CAST(result AS BLOB)`,
		"unassigned generation":  `UPDATE tenants SET generation=generation+1 WHERE is_default=1`,
		"assigned generation":    `UPDATE tenants SET generation=generation+1 WHERE is_default=0`,
		"state time":             `UPDATE tenants SET state_ms=state_ms+1 WHERE is_default=0`,
		"suspended":              `UPDATE tenants SET state='suspended' WHERE is_default=0`,
		"schema":                 `UPDATE tenants SET schema_version=schema_version+1 WHERE is_default=1`,
		"entity":                 `UPDATE sign_in_settings SET saml_entity_id=saml_entity_id||'/other'`,
		"inactive":               `UPDATE sign_in_settings SET active=0`,
		"certificate":            `UPDATE sign_in_settings SET saml_signing_certificate=''`,
		"version":                `UPDATE sign_in_settings SET version=version+1`,
		"mapping metadata":       `UPDATE tenant_role_mappings SET display_name='Changed' WHERE target=(SELECT id FROM tenants WHERE is_default=0)`,
		"mapping role":           `UPDATE tenant_role_mappings SET role='admin' WHERE target=(SELECT id FROM tenants WHERE is_default=0)`,
		"platform grant":         `INSERT INTO tenant_role_mappings SELECT 'platform',NULL,source,kind,value,display_name,'admin',created_ms FROM tenant_role_mappings WHERE target=(SELECT id FROM tenants WHERE is_default=0)`,
		"second role":            `INSERT INTO tenant_role_mappings SELECT t.id,t.id,m.source,m.kind,m.value,m.display_name,'operator',m.created_ms FROM tenant_role_mappings m JOIN tenants t ON t.is_default=1 WHERE m.target<>t.id`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := reconcileJournalCopy(t, p.splitSAMLFixture)
			before := samlDBSnapshot(t, s.DB)
			accessOK(t, CheckSAMLGuestHandoffTx(ctx, before, e))
			accessOK(t, before.Rollback())
			var args []any
			if strings.Contains(stmt, "?1") {
				args = []any{e.Handoff.UserID}
			}
			res, err := s.DB.SQL().ExecContext(ctx, stmt, args...)
			accessOK(t, err)
			n, err := res.RowsAffected()
			if err != nil || n != 1 {
				t.Fatal("expected exactly one independent change")
			}
			tx := samlDBSnapshot(t, s.DB)
			accessOK(t, audit.CheckSnapshot(ctx, tx, e.Handoff.PlatformHead.Seq, e.Handoff.PlatformHead.Hash))
			rejectGuestHandoff(t, ctx, tx, e)
			if name == "platform grant" || name == "second role" || name == "mapping role" {
				// Even matching policy pins cannot excuse a changed effective assignment.
				x := e
				x.Mappings, err = store.AllRoleMappings(ctx, tx)
				accessOK(t, err)
				rejectGuestHandoff(t, ctx, tx, x)
			}
		})
	}
}
