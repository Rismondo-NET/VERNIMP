package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestMigratedCellApprovalFence(t *testing.T) {
	ctx := t.Context()
	id := store.NewID("tenant")
	s, opt := splitSiteWithDefault(t, 1, id)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	c := a.splitCells[0]
	instance, _, err := store.GetInstance(ctx, c.DB.SQL())
	splitCheck(t, err)
	account := store.SplitSAMLAccount{UserID: store.NewID("usr"), IDPTenant: idfixture.UUID(41), IDPSubject: idfixture.UUID(42), State: store.SplitSAMLAccountEnabled}
	b := store.SplitCellDirectoryBinding{PlatformInstanceID: a.InstanceID(ctx), CellInstanceID: instance, TenantID: id, UserID: account.UserID, Source: authn.SourceDirectory, IDPTenant: account.IDPTenant, IDPSubject: account.IDPSubject, UserRole: "viewer"}
	u := store.User{ID: b.UserID, Username: b.Source + ":" + b.IDPTenant + ":" + b.IDPSubject, Role: b.UserRole, IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: s.clk.Now()}
	splitCheck(t, store.CreateUser(ctx, c.DB.SQL(), u))
	u.Role = store.RequestOnlyRole
	splitCheck(t, store.CreateUser(ctx, a.Platform.DB.SQL(), u))
	pPin, err := os.Lstat(a.Platform.DB.Path())
	splitCheck(t, err)
	cPin, err := os.Lstat(c.DB.Path())
	splitCheck(t, err)
	if !c.stateChange.TryLock() {
		t.Fatal("busy generation")
	}
	defer c.stateChange.Unlock()
	if !c.admission.closeIdle() || !c.drainedForHandoff(ctx, false) {
		t.Fatal("cannot close generation")
	}
	var target authn.SAMLRevocationTarget
	splitCheck(t, a.Platform.DB.Tx(ctx, func(pt *sql.Tx) error {
		rows, err := authn.SAMLRevocationTargetsTx(ctx, pt, b.PlatformInstanceID, nil)
		if err != nil || len(rows) != 1 {
			return store.ErrConflict
		}
		target = rows[0]
		return nil
	}))
	check := func(expected store.SplitSAMLAccount, want error) {
		t.Helper()
		p, err := a.guestPlatformReader(pPin)(ctx)
		splitCheck(t, err)
		defer func() { splitCheck(t, p.Close()) }()
		splitCheck(t, p.Tx(ctx, func(pt *sql.Tx) error {
			r, err := a.guestReader(target, c, cPin)(ctx)
			if err != nil {
				return err
			}
			return errors.Join(r.Tx(ctx, func(ct *sql.Tx) error {
				if err := store.CheckSplitSAMLCellReconcile(ctx, ct, b, b.Source, store.SplitCellDirectoryPresent); err != nil {
					return err
				}
				if err := a.checkMigratedCellTx(ctx, pt, ct, target, expected, b); !errors.Is(err, want) {
					t.Fatal("unexpected migrated cell decision")
				}
				return nil
			}), r.Close())
		}))
	}
	check(account, nil)
	wrong := account
	wrong.IDPSubject = idfixture.UUID(43)
	check(wrong, store.ErrConflict)
	_, err = c.DB.SQL().ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES(?, 'single_use','active','force_renew',?,?3,?3+1)`, store.NewID("apv"), b.UserID, store.Ms(s.clk.Now()))
	splitCheck(t, err)
	check(account, store.ErrConflict)
	s.clk.Advance(time.Millisecond)
	check(account, nil)
	splitCheck(t, store.SetUserDisabled(ctx, a.Platform.DB.SQL(), account.UserID, true))
	check(account, store.ErrConflict)
}

// Pin the normal binding before closing admission. Only the scope that closed
// the idle generation can use this observation, and never for a session entry.
func TestGuestMaintenanceJournal(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"prepared", "lostAtReadback", "handoff", "staged", "receiptScopeLost", "viewer", "viewerRollback", "viewerDrift", "viewerSession", "viewerSessionLost"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			testGuestMaintenanceJournal(t, mode)
		})
	}
}

func testGuestMaintenanceJournal(t *testing.T, mode string) {
	loseBinding := mode == "lostAtReadback"
	sessionMode := mode == "viewerSession" || mode == "viewerSessionLost"
	decideViewer := mode == "viewer" || mode == "viewerRollback" || mode == "viewerDrift" || sessionMode
	stageCell := mode == "staged" || mode == "receiptScopeLost" || decideViewer
	ctx := t.Context()
	id := store.NewID("tenant")
	s, opt := splitSiteWithDefault(t, 1, id)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	closed := false
	defer func() {
		if !closed {
			splitCheck(t, a.Close())
		}
	}()
	c := a.splitCells[0]
	p := a.Platform
	installation := a.InstanceID(ctx)
	directory := idfixture.UUID(11)
	subject := idfixture.UUID(12)
	group := idfixture.UUID(13)
	const origin = "https://console.proxy.example.test"
	idp := samldouble.New(t, directory, s.clk.Now())
	splitCheck(t, store.PutSignInSettings(ctx, p.DB.SQL(), store.SignInSettings{TenantID: directory, Version: 1, Active: true, Protocol: store.SignInProtocolSAML, Updated: s.clk.Now(), SessionMinutes: 60, LocalSignIn: store.LocalSignInAll, SAMLEntityID: origin, SAMLSigningCertificate: idp.CertificatePEM(), Roles: &store.EntraRoles{GroupMapping: true, Groups: []store.GroupRole{{Group: group, DisplayName: "Readers", Role: "viewer"}}}}))
	splitCheck(t, store.CreateTenantRoleMapping(ctx, p.DB.SQL(), store.TenantRoleMapping{Target: id, Role: "viewer", DisplayName: "Readers", Created: s.clk.Now(), DirectoryClaim: store.DirectoryClaim{Source: authn.SourceDirectory, Kind: "group", Value: group}}))
	fed := authn.Federation{Service: p.Auth, RedirectURI: origin + authn.SignInCallbackPath}
	start, err := fed.StartSignIn(ctx)
	splitCheck(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	in := authn.Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: idp.Response(t, samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, IssueInstant: s.clk.Now(), ObjectID: subject, Groups: []string{group}, SignBoth: true})}
	s.clk.Advance(time.Second)
	splitCheck(t, c.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.cell", ObjectID: id}))
	if !c.stateChange.TryLock() {
		t.Fatal("state transition busy")
	}
	defer c.stateChange.Unlock()
	var target authn.SAMLRevocationTarget
	splitCheck(t, p.DB.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := authn.SAMLRevocationTargetsTx(ctx, tx, installation, nil)
		if err != nil || len(rows) != 1 || rows[0].TenantID != id || !p.Audit.MatchesTenant(ctx, tx, id, c.DB, c.Audit) {
			return store.ErrConflict
		}
		target = rows[0]
		return nil
	}))
	pin, err := os.Lstat(c.DB.Path())
	splitCheck(t, err)
	if !c.admission.closeIdle() {
		t.Fatal("could not acquire admission fence")
	}
	// Keep admission closed until fixture shutdown even on an uncertain outcome.
	if !c.drainedForHandoff(ctx, false) {
		t.Fatal("cell not idle")
	}
	scope, revoke := context.WithCancel(ctx)
	defer revoke()
	platformPin, err := os.Lstat(p.DB.Path())
	splitCheck(t, err)
	instance, _, err := store.GetInstance(ctx, c.DB.SQL())
	splitCheck(t, err)
	head, err := c.Audit.Head(ctx)
	splitCheck(t, err)
	platformHead, err := p.Audit.Head(ctx)
	splitCheck(t, err)
	openCell := a.guestReader(target, c, pin)
	check := maintenanceJournalCheck(scope, a, c, target, pin, platformPin, instance, head)
	splitCheck(t, p.DB.Tx(ctx, func(tx *sql.Tx) error {
		splitCheck(t, check(ctx, target, c.DB, c.Audit))
		wrong := target
		wrong.Generation++
		for _, err := range []error{check(ctx, wrong, c.DB, c.Audit), check(ctx, target, p.DB, c.Audit), check(ctx, target, c.DB, p.Audit)} {
			if !errors.Is(err, store.ErrConflict) {
				t.Fatal("wrong journal accepted")
			}
		}
		if p.Audit.MatchesTenant(ctx, tx, id, c.DB, c.Audit) {
			t.Fatal("normal writer available during maintenance")
		}
		if _, err := p.Audit.LoginTenant(ctx, tx, id, []string{id}); !errors.Is(err, store.ErrConflict) {
			t.Fatal("normal login available during maintenance")
		}
		if err := p.Audit.SessionEntry(ctx, tx, store.NewID("usr"), "", id); !errors.Is(err, store.ErrConflict) {
			t.Fatal("session entry available during maintenance")
		}
		return nil
	}))
	plan := authn.SAMLGuestPlan{PlatformInstanceID: installation, PlatformHead: platformHead, CheckJournal: check, OpenPlatformReader: a.guestPlatformReader(platformPin), Cells: []authn.SAMLGuestCell{{SAMLCellGeneration: target.SAMLCellGeneration, CellInstanceID: instance, Head: head, DB: c.DB, Audit: c.Audit, OpenReader: openCell}}}
	var checked string
	plan.Check = func(ctx context.Context, row authn.SAMLRevocationTarget, b store.SplitCellDirectoryBinding, h audit.Head) error {
		if b.UserID == "" || checked != "" || row != target || h != head || b.CellInstanceID != instance || b.IDPTenant != directory || b.IDPSubject != subject || b.TenantID != id || b.PlatformInstanceID != installation {
			return store.ErrConflict
		}
		checked = b.UserID
		r, err := openCell(ctx)
		if err != nil {
			return err
		}
		return errors.Join(r.Tx(ctx, func(tx *sql.Tx) error {
			var n int
			if tx.QueryRowContext(ctx, `SELECT count(*) FROM approvals`).Scan(&n) != nil || n != 0 {
				return store.ErrConflict
			}
			return store.CheckSplitCellDirectoryAbsent(ctx, tx, b, authn.SourceDirectory)
		}), r.Close())
	}
	openPlatform := plan.OpenPlatformReader
	reads := 0
	plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
		reads++
		if loseBinding {
			revoke()
		}
		return openPlatform(ctx)
	}
	var published audit.Head
	var expected authn.SAMLGuestHandoffExpectation
	if mode == "handoff" || stageCell {
		flow, err := store.GetSignInFlow(ctx, p.DB.SQL(), start.FlowID)
		splitCheck(t, err)
		mappings, err := store.AllRoleMappings(ctx, p.DB.SQL())
		splitCheck(t, err)
		expected = authn.SAMLGuestHandoffExpectation{Before: platformHead, PendingFlow: flow,
			IDPTenant: directory, IDPSubject: subject, EntityID: origin, Now: s.clk.Now(),
			Claims:  []store.DirectoryClaim{{Source: authn.SourceDirectory, Kind: "group", Value: group}},
			Targets: []authn.SAMLRevocationTarget{target}, Mappings: mappings}
		projection := authn.SAMLGuestProjection{Target: target, CellInstanceID: instance, Role: authz.Viewer}
		out, err := fed.PrepareSAMLGuestHandoff(ctx, in, plan, projection)
		splitCheck(t, err)
		if reads != 2 || out.UserID != checked || out.Projection != projection || out.CellHead != head || out.PlatformHead.Seq != platformHead.Seq+3 {
			t.Fatal("wrong guest handoff")
		}
		published = out.PlatformHead
		expected.Handoff = out
	} else {
		out, err := fed.PrepareSAMLGuest(ctx, in, plan)
		if reads != 1 {
			t.Fatal("unexpected preparation readback count")
		}
		if loseBinding {
			if !errors.Is(err, store.ErrConflict) || out != (authn.SAMLGuestPreparation{}) {
				t.Fatal("lost binding returned a guest")
			}
		} else {
			splitCheck(t, err)
			if out.UserID != checked || out.Selected != target.SAMLCellGeneration {
				t.Fatal("wrong guest preparation")
			}
		}
	}
	if checked == "" || c.admission.open() {
		t.Fatal("missing fenced readback")
	}
	// A second pair of fresh readers must see the same platform identity and
	// no cell projection. This is not proof that the guest never existed.
	if !loseBinding {
		reader, err := openPlatform(ctx)
		splitCheck(t, err)
		splitCheck(t, errors.Join(reader.Tx(ctx, func(pt *sql.Tx) error {
			if mode == "handoff" || stageCell {
				expected.Now = s.clk.Now()
				wrong := expected
				wrong.IDPSubject = group
				if !errors.Is(authn.CheckSAMLGuestHandoffTx(ctx, pt, wrong), store.ErrConflict) {
					return errors.New("handoff accepted another subject")
				}
				if authn.CheckSAMLGuestHandoffTx(ctx, pt, expected) != nil {
					return errors.New("independent handoff verification failed")
				}
				observed, err := splitSnapshotHead(ctx, pt)
				if err != nil || observed != published || audit.CheckSnapshot(ctx, pt, published.Seq, published.Hash) != nil {
					return store.ErrConflict
				}
				var action, outcome string
				if pt.QueryRowContext(ctx, `SELECT action,outcome FROM main.audit_log WHERE seq=?`, published.Seq).Scan(&action, &outcome) != nil || action != authn.SAMLGuestPreparedAction || outcome != "prepared" {
					return store.ErrConflict
				}
			}
			u, err := store.GetUserByIdentity(ctx, pt, directory, subject)
			if err != nil || u.ID != checked || u.Disabled || u.Retired {
				return store.ErrConflict
			}
			facts, err := store.ListPlatformVerifiedGroups(ctx, pt, checked)
			if err != nil || len(facts) != 1 || facts[0].DirectoryClaim != (store.DirectoryClaim{Source: authn.SourceDirectory, Kind: "group", Value: group}) {
				return store.ErrConflict
			}
			cell, err := openCell(ctx)
			if err != nil {
				return err
			}
			return errors.Join(cell.Tx(ctx, func(ct *sql.Tx) error {
				observed, err := splitSnapshotHead(ctx, ct)
				if err != nil || observed != head || audit.CheckSnapshot(ctx, ct, head.Seq, head.Hash) != nil {
					return store.ErrConflict
				}
				b := store.SplitCellDirectoryBinding{PlatformInstanceID: installation, CellInstanceID: instance, TenantID: id, UserID: checked, Source: authn.SourceDirectory, IDPTenant: directory, IDPSubject: subject}
				return a.checkGuestCellTx(ctx, pt, ct, target, b)
			}), cell.Close())
		}), reader.Close()))
	}
	// The platform commit precedes readback. A conflict is not permission to retry.
	u, err := store.GetUserByIdentity(ctx, p.DB.SQL(), directory, subject)
	splitCheck(t, err)
	if u.ID != checked {
		t.Fatal("wrong platform identity")
	}
	var n int
	splitCheck(t, p.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE user_id=?`, checked).Scan(&n))
	if n != 0 {
		t.Fatal("guest session created")
	}
	splitCheck(t, c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM users WHERE id=? OR idp_subject=?`, checked, subject).Scan(&n))
	if n != 0 {
		t.Fatal("guest projected into cell")
	}
	if stageCell {
		// This fixture owns a new cell and a new synthetic provider pair from
		// inception. Current absence alone is not sufficient on installed data.
		b := store.SplitCellDirectoryBinding{PlatformInstanceID: installation, CellInstanceID: instance, TenantID: id, UserID: checked, Source: authn.SourceDirectory, IDPTenant: directory, IDPSubject: subject}
		created := store.T(store.Ms(s.clk.Now()))
		event := audit.Event{Actor: "system", Action: "directory.saml_guest_staged", ObjectType: "user", ObjectID: checked, Outcome: "staged",
			Detail: map[string]any{"platformSeq": published.Seq, "platformHash": published.Hash, "tenantId": id, "generation": target.Generation, "createdMs": store.Ms(created)}}
		detail, err := json.Marshal(event.Detail)
		splitCheck(t, err)
		paired := func(write bool, fn func(*sql.Tx) error) error {
			r, err := openPlatform(scope)
			if err != nil {
				return err
			}
			return errors.Join(r.Tx(scope, func(pt *sql.Tx) error {
				visit := func(ct *sql.Tx) error {
					expected.Now = s.clk.Now()
					if a.checkDirectoryFenceTx(scope, pt, ct, target, b) != nil || authn.CheckSAMLGuestHandoffTx(scope, pt, expected) != nil {
						return store.ErrConflict
					}
					return fn(ct)
				}
				if write {
					return c.DB.Tx(scope, visit)
				}
				cell, err := openCell(scope)
				if err != nil {
					return err
				}
				return errors.Join(cell.Tx(scope, visit), cell.Close())
			}), r.Close())
		}
		verifyEvent := func(ct *sql.Tx) error {
			end, err := splitSnapshotHead(scope, ct)
			var ok bool
			if err != nil || end.Seq != head.Seq+1 || audit.CheckSnapshot(scope, ct, end.Seq, end.Hash) != nil ||
				ct.QueryRowContext(scope, `SELECT prev_hash=? AND actor=? AND action=? AND object_type=? AND object_id=? AND outcome=? AND detail=? FROM main.audit_log WHERE seq=?`,
					head.Hash, event.Actor, event.Action, event.ObjectType, event.ObjectID, event.Outcome, string(detail), end.Seq).Scan(&ok) != nil || !ok {
				return store.ErrConflict
			}
			return nil
		}
		rollback := errors.New("before cell commit")
		stage := func(ct *sql.Tx) error {
			if check(scope, target, c.DB, c.Audit) != nil || store.StageSplitSAMLGuestCell(scope, ct, b, authn.SourceDirectory, created) != nil {
				return store.ErrConflict
			}
			if err := c.Audit.AppendTx(scope, ct, event); err != nil {
				return err
			}
			return verifyEvent(ct)
		}
		if err := paired(true, func(ct *sql.Tx) error {
			if err := stage(ct); err != nil {
				return err
			}
			return rollback
		}); !errors.Is(err, rollback) {
			t.Fatalf("missed rollback: %v", err)
		}
		splitCheck(t, paired(false, func(ct *sql.Tx) error {
			return store.CheckSplitCellDirectoryAbsent(scope, ct, b, authn.SourceDirectory)
		}))
		splitCheck(t, paired(true, stage))
		// Observe the committed pair independently, without replaying the writer.
		staged, err := c.Audit.Head(scope)
		splitCheck(t, err)
		splitCheck(t, paired(false, func(ct *sql.Tx) error {
			if err := verifyEvent(ct); err != nil {
				return err
			}
			return store.CheckStagedSplitSAMLGuestCell(scope, ct, b, authn.SourceDirectory, created)
		}))
		plan.CheckJournal = maintenanceJournalCheck(scope, a, c, target, pin, platformPin, instance, staged)
		expected.Now = s.clk.Now()
		confirmation := authn.SAMLGuestStagedPlan{Expected: expected, Plan: plan, Created: created, CellHead: staged}
		visits := 0
		confirmation.Check = func(ctx context.Context, pt, ct *sql.Tx, row authn.SAMLRevocationTarget, got store.SplitCellDirectoryBinding) error {
			if scope.Err() != nil || row != target || got != b || a.checkDirectoryFenceTx(ctx, pt, ct, row, got) != nil ||
				store.CheckStagedSplitSAMLGuestCell(ctx, ct, got, authn.SourceDirectory, created) != nil || c.Approvals.CheckDirectoryApprovalsTx(ctx, ct, checked) != nil {
				return store.ErrConflict
			}
			visits++
			if visits == 2 && mode == "receiptScopeLost" {
				revoke()
			}
			return nil
		}
		receipt, err := p.Auth.RecordSAMLGuestStaged(scope, confirmation)
		if mode == "receiptScopeLost" {
			if !errors.Is(err, store.ErrConflict) || receipt != (audit.Head{}) || visits != 2 {
				t.Fatal("lost maintenance scope returned a confirmation")
			}
			// Inspect the durable outcome without reissuing the operation.
			receipt, err = p.Audit.Head(ctx)
		}
		splitCheck(t, err)
		if visits != 2 || receipt.Seq != published.Seq+1 || c.admission.open() {
			t.Fatal("unconfirmed staged receipt or unexpected admission")
		}
		r, err := openPlatform(ctx)
		splitCheck(t, err)
		splitCheck(t, errors.Join(r.Tx(ctx, func(pt *sql.Tx) error {
			end, err := splitSnapshotHead(ctx, pt)
			var ok bool
			if err != nil || end != receipt || audit.CheckSnapshot(ctx, pt, end.Seq, end.Hash) != nil ||
				pt.QueryRowContext(ctx, `SELECT prev_hash=? AND action=? AND outcome='observed' AND object_id=?
					AND json_extract(detail,'$.cellHash')=? AND json_extract(detail,'$.cellSeq')=?
					AND NOT EXISTS(SELECT 1 FROM main.sessions) FROM main.audit_log WHERE seq=?`,
					published.Hash, authn.SAMLGuestStagedReceiptAction, checked, staged.Hash, staged.Seq, end.Seq).Scan(&ok) != nil || !ok {
				return store.ErrConflict
			}
			return nil
		}), r.Close()))
		if decideViewer {
			s.clk.Advance(time.Second)
			next, err := fed.StartSignIn(scope)
			splitCheck(t, err)
			pending, err := store.GetSignInFlow(scope, p.DB.SQL(), next.FlowID)
			splitCheck(t, err)
			request := samldouble.ParseRequest(t, next.URL)
			if next.FlowID == start.FlowID || request.ID == req.ID || request.ACS != req.ACS || request.Issuer != req.Issuer {
				t.Fatal("expected independent sign-in on the same provider")
			}
			callback := authn.Callback{Cookie: next.Cookie, State: request.RelayState, SAMLResponse: idp.Response(t, samldouble.Login{
				RequestID: request.ID, EntityID: request.Issuer, ACS: request.ACS, IssueInstant: s.clk.Now(), ObjectID: subject, Groups: []string{group}, SignBoth: true})}
			s.clk.Advance(time.Second)
			confirmation.Expected.Now = s.clk.Now()
			decision, err := fed.DecideSAMLGuestViewer(scope, callback, authn.SAMLGuestViewerPlan{Staged: confirmation, Receipt: receipt, PendingFlow: pending})
			splitCheck(t, err)
			if decision.Head.Seq != receipt.Seq+1 || c.admission.open() {
				t.Fatal("missing viewer intent or premature admission")
			}
			// The staged reader retains the original, role-free binding.
			viewerBinding := b
			viewerBinding.UserRole = "viewer"
			proof := store.SplitSAMLGuestViewerProof{Created: created, Generation: target.Generation, PlatformSeq: published.Seq, PlatformHash: published.Hash,
				StagedSeq: staged.Seq, StagedHash: staged.Hash, BeforeHash: head.Hash, ReceiptSeq: receipt.Seq, ReceiptHash: receipt.Hash, CheckSnapshot: audit.CheckSnapshot}
			viewer := event
			viewer.Action, viewer.Outcome = "directory.saml_guest_viewer", "activated"
			viewer.Detail = map[string]any{"platformSeq": published.Seq, "platformHash": published.Hash, "tenantId": id, "generation": target.Generation,
				"createdMs": store.Ms(created), "receiptSeq": receipt.Seq, "receiptHash": receipt.Hash}
			var end audit.Head
			platform, err := openPlatform(scope)
			splitCheck(t, err)
			stop := errors.New("before viewer commit")
			err = platform.Tx(scope, func(pt *sql.Tx) error {
				return c.DB.Tx(scope, func(ct *sql.Tx) error {
					if a.checkDirectoryFenceTx(scope, pt, ct, target, b) != nil || decision.CheckTx(scope, pt) != nil {
						return store.ErrConflict
					}
					var before int64
					if err := ct.QueryRowContext(scope, `SELECT total_changes()`).Scan(&before); err != nil {
						return err
					}
					proof.Now = s.clk.Now()
					if err := store.ApplySplitSAMLGuestViewer(scope, ct, viewerBinding, authn.SourceDirectory, proof); err != nil {
						return err
					}
					if err := c.Audit.AppendTx(scope, ct, viewer); err != nil {
						return err
					}
					var headErr error
					end, headErr = splitSnapshotHead(scope, ct)
					if headErr != nil {
						return headErr
					}
					proof.Now = s.clk.Now()
					if err := store.CheckSplitSAMLGuestViewerWriter(scope, ct, viewerBinding, authn.SourceDirectory, proof, end.Seq, end.Hash, before); err != nil {
						return err
					}
					if mode == "viewerRollback" {
						return stop
					}
					return nil
				})
			})
			splitCheck(t, platform.Close())
			if mode == "viewerRollback" {
				if !errors.Is(err, stop) {
					t.Fatalf("missed viewer rollback: %v", err)
				}
			} else {
				splitCheck(t, err)
			}
			checkViewer := func(ctx context.Context, pt, ct *sql.Tx, row authn.SAMLRevocationTarget, got store.SplitCellDirectoryBinding) error {
				if scope.Err() != nil || row != target || got != viewerBinding || a.checkDirectoryFenceTx(ctx, pt, ct, row, got) != nil ||
					c.Approvals.CheckDirectoryReconcileTx(ctx, ct, got.UserID) != nil {
					return store.ErrConflict
				}
				current := proof
				current.Now = s.clk.Now()
				return store.CheckSplitSAMLGuestViewer(ctx, ct, got, authn.SourceDirectory, current, end.Seq, end.Hash)
			}
			fresh, err := openPlatform(scope)
			splitCheck(t, err)
			splitCheck(t, errors.Join(fresh.Tx(scope, func(pt *sql.Tx) error {
				observed, err := splitSnapshotHead(scope, pt)
				if err != nil || observed != decision.Head || audit.CheckSnapshot(scope, pt, observed.Seq, observed.Hash) != nil {
					return store.ErrConflict
				}
				if !errors.Is(checkViewerObservation(scope, pt, receipt, end, observed, checked), store.ErrConflict) {
					return errors.New("viewer intent counted as completed cell observation")
				}
				flow, err := store.GetSignInFlow(scope, pt, pending.ID)
				if err != nil || flow.State != store.FlowExchanging {
					return store.ErrConflict
				}
				if mode == "viewerRollback" && !errors.Is(decision.CheckTx(scope, pt), store.ErrConflict) {
					return errors.New("rolled-back viewer decision reusable")
				}
				cell, err := openCell(scope)
				if err != nil {
					return err
				}
				return errors.Join(cell.Tx(scope, func(ct *sql.Tx) error {
					if a.checkDirectoryFenceTx(scope, pt, ct, target, b) != nil {
						return store.ErrConflict
					}
					if mode == "viewerRollback" {
						if err := verifyEvent(ct); err != nil {
							return err
						}
						return store.CheckStagedSplitSAMLGuestCell(scope, ct, b, authn.SourceDirectory, created)
					}
					if !errors.Is(checkViewer(scope, pt, ct, target, b), store.ErrConflict) {
						return errors.New("role-free binding accepted after viewer transition")
					}
					return checkViewer(scope, pt, ct, target, viewerBinding)
				}), cell.Close())
			}), fresh.Close()))
			if mode != "viewerRollback" {
				finish := authn.SAMLGuestViewerFinishPlan{CellHead: end, Check: checkViewer,
					CheckJournal: maintenanceJournalCheck(scope, a, c, target, pin, platformPin, instance, end)}
				confirmed, err := decision.Finish(scope, finish)
				splitCheck(t, err)
				r, err := openPlatform(scope)
				splitCheck(t, err)
				splitCheck(t, errors.Join(r.Tx(scope, func(pt *sql.Tx) error {
					if err := checkViewerObservation(scope, pt, decision.Head, end, confirmed, checked); err != nil {
						return err
					}
					if !errors.Is(checkViewerObservation(scope, pt, decision.Head, staged, confirmed, checked), store.ErrConflict) {
						return errors.New("viewer receipt accepted previous cell head")
					}
					for id, state := range map[string]string{start.FlowID: store.FlowFailed, next.FlowID: store.FlowExchanging} {
						flow, err := store.GetSignInFlow(scope, pt, id)
						if err != nil || flow.State != state {
							return store.ErrConflict
						}
					}
					return nil
				}), r.Close()))
				// A receipt records the past. Recheck the live projection under the
				// original pins even when neither audit head has moved.
				if mode == "viewerDrift" {
					splitCheck(t, store.SetUserDisabled(scope, c.DB.SQL(), checked, true))
				}
				platform, err := openPlatform(scope)
				splitCheck(t, err)
				splitCheck(t, errors.Join(platform.Tx(scope, func(pt *sql.Tx) error {
					if err := checkViewerObservation(scope, pt, decision.Head, end, confirmed, checked); err != nil {
						return err
					}
					if err := finish.CheckJournal(scope, target, c.DB, c.Audit); err != nil {
						return err
					}
					cell, err := openCell(scope)
					if err != nil {
						return err
					}
					return errors.Join(cell.Tx(scope, func(ct *sql.Tx) error {
						err := checkViewer(scope, pt, ct, target, viewerBinding)
						if mode != "viewerDrift" {
							return err
						}
						if !errors.Is(err, store.ErrConflict) {
							return errors.New("disabled viewer accepted after receipt")
						}
						return nil
					}), cell.Close())
				}), platform.Close()))
				if sessionMode {
					open, closeWindow, read := guestSessionWindow(scope, a, c, target, pin, platformPin)
					post := func(ctx context.Context, row authn.SAMLRevocationTarget, db *store.DB, w *audit.Writer) error {
						if row != target || db != c.DB || w != c.Audit || c.admission.open() {
							return store.ErrConflict
						}
						tip, err := w.Head(ctx)
						if err != nil || tip.Seq != end.Seq { // closed again: the copy waits
							return store.ErrConflict
						}
						return maintenanceJournalCheck(scope, a, c, target, pin, platformPin, instance, tip)(ctx, row, db, w)
					}
					pair := func(ctx context.Context, pt, ct *sql.Tx, row authn.SAMLRevocationTarget, got store.SplitCellDirectoryBinding) error {
						if scope.Err() != nil || row != target || got != viewerBinding || a.checkDirectoryFenceTx(ctx, pt, ct, row, got) != nil {
							return store.ErrConflict
						}
						if err := c.Approvals.CheckDirectoryReconcileTx(ctx, ct, checked); err != nil {
							return err
						}
						if mode == "viewerSessionLost" {
							revoke() // Platform commit succeeded; final paired read cannot finish.
						}
						return nil
					}
					result, err := decision.StartSession(scope, authn.SAMLGuestViewerSessionPlan{Receipt: confirmed,
						Open: open, Close: closeWindow, OpenViewerReader: read, CheckJournal: post, Check: pair})
					if c.admission.open() {
						c.admission.closeIdle()
						t.Fatal("guest session window left admission open")
					}
					if mode == "viewerSessionLost" {
						if !errors.Is(err, store.ErrConflict) || result.Session != nil || scope.Err() == nil {
							t.Fatal("uncertain login returned a session or missed readback loss")
						}
						// Inspect durable state only. Do not repeat or compensate the login.
						r, err := openPlatform(ctx)
						splitCheck(t, err)
						splitCheck(t, errors.Join(r.Tx(ctx, func(pt *sql.Tx) error {
							flow, err := store.GetSignInFlow(ctx, pt, next.FlowID)
							if err != nil || flow.State != store.FlowUsed {
								return store.ErrConflict
							}
							return pt.QueryRowContext(ctx, `SELECT count(*) FROM main.sessions WHERE user_id=?`, checked).Scan(&n)
						}), r.Close()))
						if n != 1 {
							t.Fatal("uncertain login did not retain the committed session")
						}
					} else {
						splitCheck(t, err)
						checkGuestSession(t, scope, a, c, result.Session, checked, start.FlowID, next.FlowID, confirmed, end)
					}
				}
			}
			wantSessions := 0
			if mode == "viewerSessionLost" {
				wantSessions = 1
			}
			splitCheck(t, p.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&n))
			if n != wantSessions || c.admission.open() {
				t.Fatal("unexpected guest session count or open admission")
			}
		}
	}
	revoke()
	if !errors.Is(check(ctx, target, c.DB, c.Audit), store.ErrConflict) {
		t.Fatal("released scope retained journal access")
	}
	// A crash can leave only the first commit, before the handoff event.
	closed = true
	splitCheck(t, a.Close())
	started, err := New(ctx, s.cfg, opt)
	if started != nil {
		_ = started.Close()
		t.Fatal("pending guest handoff admitted on restart")
	}
	if err == nil || err.Error() != "split platform unavailable" {
		t.Fatal("unexpected handoff restart result")
	}
}

// Only for a single-cell fixture that never calls Run and retains stateChange.
// The normal journal is ready only during the selected writer's entry. Never
// use this as an installed drain or as permission to serve requests.
func guestSessionWindow(scope context.Context, a, c *App, target authn.SAMLRevocationTarget, pin, platformPin os.FileInfo) (func(context.Context) error, func() error, func(context.Context) (*store.DB, error)) {
	p, db, journal := a.Platform, c.DB, c.Audit
	platformPath, cellPath := p.DB.Path(), db.Path()
	bound := func() bool {
		if scope.Err() != nil || a.Platform != p || len(a.splitCells) != 1 || a.splitCells[0] != c || c.Platform != p ||
			c.DB != db || c.Audit != journal || c.Generation != target.Generation || string(c.ID) != target.TenantID ||
			c.Default != target.Default || a.chainAlert.Load() || c.chainAlert.Load() || a.consoleListener.Load() != nil {
			return false
		}
		file, err := os.Lstat(platformPath)
		return err == nil && file.Mode().IsRegular() && os.SameFile(file, platformPin) && p.DB.Path() == platformPath && db.Path() == cellPath
	}
	opened := false
	open := func(ctx context.Context) error {
		if opened || ctx.Err() != nil || !bound() || c.admission.open() {
			return store.ErrConflict
		}
		reader, err := a.guestReader(target, c, pin)(ctx)
		if err != nil || reader.Close() != nil || !bound() {
			return store.ErrConflict
		}
		opened = true
		c.admission.reopen()
		return nil
	}
	closeWindow := func() error {
		if !opened || !c.admission.closeIdle() || !bound() {
			return store.ErrConflict
		}
		return nil
	}
	reader := func(ctx context.Context) (*store.DB, error) {
		return openGuestReader(ctx, cellPath, pin, func() bool { return opened && bound() && c.admission.open() })
	}
	return open, closeWindow, reader
}

// Verify the ordinary session independently of the exchange result. Never
// print a session, browser binding or token, even on a failed assertion.
func checkGuestSession(t *testing.T, ctx context.Context, a, c *App, session *authn.Session, user, first, second string, receipt, viewer audit.Head) {
	t.Helper()
	p := a.Platform
	tenant := string(c.ID)
	if session == nil || session.Token == "" || session.CSRF == "" || !authn.CheckCSRF(session.Token, session.CSRF) ||
		session.User.ID != user || session.User.Role != "viewer" || session.PlatformAdmin || session.ActiveTenantID != tenant ||
		len(session.TenantIDs) != 1 || session.TenantIDs[0] != tenant || c.admission.open() {
		t.Fatal("unexpected guest session authority or admission state")
	}
	for id, state := range map[string]string{first: store.FlowFailed, second: store.FlowUsed} {
		flow, err := store.GetSignInFlow(ctx, p.DB.SQL(), id)
		if err != nil || flow.State != state {
			t.Fatal("unexpected terminal sign-in state")
		}
	}
	var n int
	splitCheck(t, p.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM main.sessions`).Scan(&n))
	if n != 1 {
		t.Fatal("expected exactly one platform session")
	}
	const entry = `SELECT json_extract(detail,'$.correlationId') FROM main.audit_log
		WHERE actor=? AND action='session.tenant_entered' AND object_type='tenant' AND object_id=? AND outcome=? AND seq>?`
	var observed string
	splitCheck(t, p.DB.SQL().QueryRowContext(ctx, entry, user, tenant, "ok", receipt.Seq).Scan(&observed))
	// The tenant copies the entry while its admission is open, or later.
	splitCheck(t, c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>? AND NOT (seq=? AND json_extract(detail,'$.correlationId')=?)`, viewer.Seq, viewer.Seq+1, observed).Scan(&n))
	if observed == "" || n != 0 {
		t.Fatal("the entry is missing, or the tenant's log moved by something else")
	}
	u, binding, err := p.Auth.AuthenticateSession(ctx, session.Token)
	if err != nil || u.ID != user || u.Role != "viewer" || u.Disabled || u.Retired || len(u.TeamGrants) != 0 ||
		binding.PlatformAdmin || binding.Projected || binding.ActiveTenantID != tenant || len(binding.TenantIDs) != 1 || binding.TenantIDs[0] != tenant {
		t.Fatal("persisted session did not resolve to the assigned viewer")
	}
	// A maintenance session has a cell account. Reopening admission alone
	// must never turn it into a supervised browser identity.
	c.admission.reopen()
	defer func() {
		if !c.admission.closeIdle() {
			t.Fatal("console request retained admission")
		}
	}()
	request := guestRequest(t, ctx, a.splitRequest(a.API.Handler()), "https://"+a.Config.AllowedHosts[0], session.Token)
	request(http.MethodGet, "session", "", "", http.StatusForbidden)
	request(http.MethodGet, "certificates", tenant, "", http.StatusForbidden)
	splitCheck(t, p.Auth.Logout(ctx, session.Token, user))
	if _, _, err := p.Auth.AuthenticateSession(ctx, session.Token); !errors.Is(err, authn.ErrSession) {
		t.Fatal("maintenance session still valid after logout")
	}
}

func guestRequest(t *testing.T, ctx context.Context, h http.Handler, origin, token string) func(string, string, string, string, int) *httptest.ResponseRecorder {
	t.Helper()
	request := func(method, resource, tab, csrf string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+"/api/v1/"+resource, nil).WithContext(ctx)
		r.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: token})
		r.Header.Set("Origin", origin)
		if tab != "" {
			r.Header.Set(httpapi.TenantHeader, tab)
		}
		if csrf != "" {
			r.Header.Set(httpapi.CSRFHeader, csrf)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: status %d, want %d", method, resource, w.Code, want)
		}
		return w
	}
	return request
}

func checkSupervisedViewerHTTP(t *testing.T, a *App, origin, token, user, tenant string) {
	t.Helper()
	ctx := t.Context()
	request := guestRequest(t, ctx, a.API.Handler(), origin, token)
	var view struct {
		ActiveTenantID, CSRFToken string
		TenantIDs                 []string
		PlatformAdmin             bool
		User                      struct{ ID, Role, Source string }
	}
	bootstrap := request(http.MethodGet, "session", "", "", http.StatusOK)
	if json.Unmarshal(bootstrap.Body.Bytes(), &view) != nil || view.User.ID != user || view.User.Role != "viewer" ||
		view.User.Source != authn.SourceDirectory || view.ActiveTenantID != tenant || view.PlatformAdmin ||
		len(view.TenantIDs) != 1 || view.TenantIDs[0] != tenant || view.CSRFToken != authn.CSRFToken(token) {
		t.Fatal("console did not report the assigned viewer session")
	}
	stale := request(http.MethodGet, "session", store.NewID("tenant"), "", http.StatusConflict)
	request(http.MethodGet, "tenants", tenant, "", http.StatusForbidden)
	request(http.MethodGet, "certificates", tenant, "", http.StatusOK)
	var problem struct{ Code string }
	if json.Unmarshal(stale.Body.Bytes(), &problem) != nil || problem.Code != "tenant_changed" {
		t.Fatal("missing stale tab indication")
	}
	request(http.MethodDelete, "session", tenant, "", http.StatusForbidden)
	request(http.MethodGet, "session", tenant, "", http.StatusOK)
	request(http.MethodDelete, "session", tenant, view.CSRFToken, http.StatusNoContent)
	request(http.MethodGet, "session", "", "", http.StatusUnauthorized)
	if _, _, err := a.Auth.AuthenticateSession(ctx, token); !errors.Is(err, authn.ErrSession) {
		t.Fatal("session still valid after logout")
	}
}

// A viewer observation must extend the exact authorization intent. It is
// never evidence of a successful login or permission to reopen admission.
func checkViewerObservation(ctx context.Context, pt *sql.Tx, intent, cell, receipt audit.Head, user string) error {
	end, err := splitSnapshotHead(ctx, pt)
	if err != nil || end != receipt || end.Seq != intent.Seq+1 || audit.CheckSnapshot(ctx, pt, end.Seq, end.Hash) != nil {
		return store.ErrConflict
	}
	var ok bool
	const query = `SELECT prev_hash=? AND actor='system' AND action='directory.saml_guest_viewer_receipt'
		AND object_type='user' AND object_id=? AND outcome='observed'
		AND json_extract(detail,'$.intentSeq')=? AND json_extract(detail,'$.intentHash')=?
		AND json_extract(detail,'$.cellSeq')=? AND json_extract(detail,'$.cellHash')=?
		AND NOT EXISTS(SELECT 1 FROM main.sessions) FROM main.audit_log WHERE seq=?`
	if pt.QueryRowContext(ctx, query, intent.Hash, user, intent.Seq, intent.Hash, cell.Seq, cell.Hash, end.Seq).Scan(&ok) != nil || !ok {
		return store.ErrConflict
	}
	return nil
}

func TestGuestRestartWithoutCreation(t *testing.T) {
	ctx := t.Context()
	s, opt := splitSiteWithDefault(t, 1, store.NewID("tenant"))
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	err = a.Platform.Audit.Append(ctx, audit.Event{Actor: "anonymous", Action: "session.sign_in", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": authn.SourceDirectory, "cell": "unreconciled"}})
	splitCheck(t, errors.Join(err, a.Close()))
	a, err = New(ctx, s.cfg, opt)
	splitCheck(t, err)
	err = a.Platform.Audit.Append(ctx, audit.Event{Actor: "system", Action: authn.SAMLGuestPreparedAction, Outcome: "prepared", ObjectType: "user", ObjectID: store.NewID("usr")})
	splitCheck(t, errors.Join(err, a.Close()))
	started, err := New(ctx, s.cfg, opt)
	if started != nil {
		_ = started.Close()
		t.Fatal("unpaired handoff admitted")
	}
	if err == nil || err.Error() != "split platform unavailable" {
		t.Fatal("unexpected unpaired handoff restart result")
	}
}

func TestDirectoryGuestCurrentProjection(t *testing.T) {
	ctx := t.Context()
	id := store.NewID("tenant")
	s, opt := splitSiteWithDefault(t, 1, id)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	c := a.splitCells[0]
	pin, err := os.Lstat(c.DB.Path())
	splitCheck(t, err)
	other, err := os.Lstat(a.Platform.DB.Path())
	splitCheck(t, err)
	instance, _, err := store.GetInstance(ctx, c.DB.SQL())
	splitCheck(t, err)
	b := store.SplitCellDirectoryBinding{PlatformInstanceID: a.InstanceID(ctx), CellInstanceID: instance, TenantID: id, UserID: store.NewID("usr"), Source: authn.SourceDirectory, IDPTenant: idfixture.UUID(31), IDPSubject: idfixture.UUID(32)}
	check := func(want error) {
		t.Helper()
		err := a.Platform.DB.Tx(ctx, func(pt *sql.Tx) error {
			targets, err := authn.SAMLRevocationTargetsTx(ctx, pt, b.PlatformInstanceID, nil)
			if err != nil || len(targets) != 1 {
				return errors.New("missing guest target")
			}
			wrong := targets[0]
			wrong.Generation++
			for _, open := range []func(context.Context) (*store.DB, error){a.guestReader(wrong, c, pin), a.guestReader(targets[0], c, other)} {
				if db, e := open(ctx); db != nil || !errors.Is(e, store.ErrConflict) {
					return errors.New("guest reader accepted mismatched pin")
				}
			}
			r, err := a.guestReader(targets[0], c, pin)(ctx)
			if err != nil {
				return err
			}
			return errors.Join(r.Tx(ctx, func(ct *sql.Tx) error { return a.checkGuestCellTx(ctx, pt, ct, targets[0], b) }), r.Close())
		})
		if !errors.Is(err, want) {
			t.Fatalf("guest state: %v, want %v", err, want)
		}
	}
	check(store.ErrConflict)
	readPlatform := a.guestPlatformReader(other)
	if db, err := readPlatform(ctx); db != nil || !errors.Is(err, store.ErrConflict) {
		t.Fatal("platform reader accepted an open cell")
	}
	if !c.admission.closeIdle() {
		t.Fatal("busy generation")
	}
	defer c.admission.reopen()
	if db, err := a.guestPlatformReader(pin)(ctx); db != nil || !errors.Is(err, store.ErrConflict) {
		t.Fatal("platform reader accepted the cell pin")
	}
	reader, err := readPlatform(ctx)
	splitCheck(t, err)
	var queryOnly bool
	splitCheck(t, reader.SQL().QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly))
	splitCheck(t, reader.Close())
	if !queryOnly || reader.SQL() == a.Platform.DB.SQL() || reader.Path() != a.Platform.DB.Path() {
		t.Fatal("expected fresh read-only platform handle")
	}
	check(nil)
	old := store.NewID("usr")
	splitCheck(t, store.CreateUser(ctx, c.DB.SQL(), store.User{ID: old, Username: "former", Role: "viewer", IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: s.clk.Now()}))
	check(store.ErrConflict)
	splitCheck(t, store.SetUserDisabled(ctx, c.DB.SQL(), old, true))
	check(store.ErrConflict)
	_, err = c.DB.SQL().ExecContext(ctx, `UPDATE users SET retired=1,idp_subject='',idp_tenant='' WHERE id=?`, old)
	splitCheck(t, err)
	check(nil) // Current absence only. This same identity was present above.
}
