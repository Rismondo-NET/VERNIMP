package authn

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (l *guestViewerLogin) viewerOnly(u store.User, t TenantSession) bool {
	h := l.cells.Expected.Handoff
	return u.ID == h.UserID && u.Role == string(authz.Viewer) && len(u.TeamGrants) == 0 && !t.PlatformAdmin &&
		t.ActiveTenantID == h.Projection.Target.TenantID && len(t.TenantIDs) == 1 && t.TenantIDs[0] == t.ActiveTenantID
}

// Pin the ordinary writer's correlation and both platform successors before
// commit. No authority is derived from the generated pair identifier alone.
func (l *guestViewerLogin) capture(ctx context.Context, tx *sql.Tx) bool {
	const suffix = `SELECT e.seq,e.hash,json_extract(e.detail,'$.correlationId'),e.ts_ms,s.ts_ms,s.seq,s.hash,
		(SELECT count(*) FROM main.audit_log) FROM main.audit_log e JOIN main.audit_log s ON s.seq=e.seq+1
		WHERE e.seq=?+1 AND typeof(e.ts_ms)='integer' AND typeof(s.ts_ms)='integer' AND e.ts_ms<=s.ts_ms AND s.ts_ms<=?`
	if tx.QueryRowContext(ctx, suffix, l.confirmed.Seq, store.Ms(l.s.Clock.Now())).Scan(&l.entry.Seq, &l.entry.Hash,
		&l.pair, &l.enteredAt, &l.signedInAt, &l.signIn.Seq, &l.signIn.Hash, &l.signIn.Rows) != nil || !samlInternalID(l.pair, "pair_") {
		return false
	}
	l.entry.Rows = l.signIn.Rows - 1
	row, err := store.GetSession(ctx, tx, digest(l.out.Token))
	if err != nil || row.UserID != l.out.User.ID || row.CSRFHash != digest(l.out.CSRF) ||
		!row.Expires.Equal(l.out.Expires) || !row.LastSeen.Equal(row.Created) || store.Ms(row.Created) < l.start ||
		store.Ms(row.Created) > l.enteredAt || !guestHandoffHead(l.entry) || !guestHandoffHead(l.signIn) {
		return false
	}
	l.row = row
	return true
}

func (l *guestViewerLogin) tenantEvent() audit.Event {
	return audit.Event{Actor: l.out.User.ID, Action: "session.tenant_entered", ObjectType: "tenant", ObjectID: l.out.ActiveTenantID,
		Outcome: audit.OutcomeOK, Detail: map[string]any{"correlationId": l.pair}}
}

// The pre-entry reader authenticated the entire prefix through confirmed.
// Authenticate that same hash in the chain ending at the exact two ordinary
// session events. Only this reader permits a used exchange and one session.
func (l *guestViewerLogin) confirmLogin(ctx context.Context, tx *sql.Tx, reader bool) bool {
	e, x := l.cells.Expected, l.x
	if !l.bound(ctx) || !viewerFileTx(ctx, tx, l.file) || !l.sameGuest() || (reader && !samlReceiptReader(ctx, tx)) {
		return false
	}
	work, err := SAMLRevocationWorkTx(ctx, tx, l.cells.Plan.PlatformInstanceID, l.signIn)
	if err != nil || len(work) != 0 || !guestEventMatches(ctx, tx, l.confirmed, l.head, l.receipt(), l.signIn.Rows) ||
		!guestEventMatches(ctx, tx, l.entry, l.confirmed, l.tenantEvent(), l.signIn.Rows) ||
		!guestEventMatches(ctx, tx, l.signIn, l.entry, audit.Event{Actor: l.out.User.ID, Action: "session.sign_in", ObjectType: "user",
			ObjectID: l.out.User.ID, Outcome: audit.OutcomeOK, Detail: viewerSignInDetail()}, l.signIn.Rows) {
		return false
	}
	cfg, err := store.GetSignInSettings(ctx, tx)
	if err != nil || !reflect.DeepEqual(cfg, x.cfg) || checkPlatformSAMLSettings(ctx, tx, x.cfg, x.flow, x.who) != nil ||
		!exactSAMLSignIn(ctx, tx, e.PendingFlow, e.IDPTenant, store.FlowFailed, 2) ||
		!exactSAMLRow(ctx, tx, x.flow, e.IDPTenant, store.FlowUsed, 2, store.NullMs(x.who.AuthTime)) ||
		!cleanGuestPrefix(ctx, tx, e.Handoff.UserID, e.Before.Seq) {
		return false
	}
	role, err := e.guestProjection(ctx, tx)
	if err != nil || !e.guestStorage(ctx, tx, role) {
		return false
	}
	state, err := guestIdentityTx(ctx, tx, e.PendingFlow, x.who, e.Claims, string(role), e.Handoff.UserID, l.row.IDHash)
	if err != nil || state.count != len(e.Claims) || !e.guestHistory(ctx, tx, state, role, l.signIn.Rows) {
		return false
	}
	id, err := l.s.tenantIdentity(ctx, tx, l.row.IDHash)
	if err != nil || id.row != l.row || !l.viewerOnly(id.user, id.TenantSession) || !reflect.DeepEqual(id.user, l.out.User) {
		return false
	}
	var exact bool
	const check = `SELECT EXISTS(SELECT 1 FROM main.sessions WHERE id_hash=? AND user_id=? AND csrf_hash=? AND active_tenant_id=?
		AND typeof(created_ms)='integer' AND typeof(expires_ms)='integer' AND typeof(last_seen_ms)='integer'
		AND confirmed_ms IS NULL AND confirmed_role='' AND confirmed_method='' AND order_install_confirm=0
		AND renewal_confirm=0 AND host_adoption_confirm=0)
		AND (SELECT ts_ms FROM main.audit_log WHERE seq=?)<=? AND (SELECT ts_ms FROM main.audit_log WHERE seq=?)<=?`
	return tx.QueryRowContext(ctx, check, l.row.IDHash, l.row.UserID, l.row.CSRFHash, l.out.ActiveTenantID,
		l.confirmed.Seq, l.start, l.signIn.Seq, store.Ms(l.s.Clock.Now())).Scan(&exact) == nil && exact && l.bound(ctx)
}

func (l *guestViewerLogin) readEnteredCells(ctx context.Context, db *store.DB, pt *sql.Tx) error {
	// The entry itself stands on the platform. The cell copies it at once or
	// when it opens again (audit.ReplaySessions). Nothing else may have moved
	// its log.
	end := l.viewer
	if err := l.post.Plan.Cells[l.selected].DB.SQL().QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM main.audit_log`).Scan(&end.Seq); err != nil {
		return err
	}
	_, err := l.post.readProjectionCells(ctx, l.s, db, pt, l.activated, end, string(authz.Viewer), l.checkEnteredCell)
	return err
}

func (l *guestViewerLogin) copied(ctx context.Context, ct *sql.Tx, tip audit.Head) bool {
	e := l.tenantEvent()
	e.Detail["direction"], e.Detail["at"] = "enter", store.T(l.enteredAt).Format(time.RFC3339)
	return tip.Seq == l.viewer.Seq+1 && guestEventMatches(ctx, ct, tip, l.viewer, e, tip.Rows)
}

func (l *guestViewerLogin) checkEnteredCell(ctx context.Context, ct *sql.Tx, b store.SplitCellDirectoryBinding) (int64, error) {
	var tip audit.Head
	var schema int64
	const query = `SELECT seq,hash,(SELECT count(*) FROM main.audit_log) FROM main.audit_log
		WHERE seq=(SELECT max(seq) FROM main.audit_log) AND typeof(ts_ms)='integer'
		AND (SELECT count(*)=1 AND count(*) FILTER(WHERE name='audit_log' AND typeof(seq)='integer' AND seq=(SELECT max(seq) FROM main.audit_log))=1
			FROM main.sqlite_sequence WHERE cast(name AS TEXT) COLLATE NOCASE='audit_log')`
	if !l.bound(ctx) || !viewerFileTx(ctx, ct, l.cellFiles[l.selected]) ||
		ct.QueryRowContext(ctx, `PRAGMA main.schema_version`).Scan(&schema) != nil || schema != l.cellSchema ||
		store.CheckSplitSAMLCellReconcile(ctx, ct, b, SourceDirectory, store.SplitCellDirectoryPresent) != nil ||
		ct.QueryRowContext(ctx, query).Scan(&tip.Seq, &tip.Hash, &tip.Rows) != nil ||
		!guestHandoffHead(tip) || (tip != l.viewer && !l.copied(ctx, ct, tip)) || audit.CheckSnapshot(ctx, ct, tip.Seq, tip.Hash) != nil {
		return 0, store.ErrConflict
	}
	// Active reconciliation alone allows historical links. A first guest must
	// still be the original canonical projection, without even revoked grants.
	const clean = `SELECT count(*)=1 AND count(*) FILTER(WHERE id=?1 AND username=?4 AND created_ms=?5 AND typeof(created_ms)='integer')=1
		AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens WHERE cast(user_id AS TEXT)=?1 OR cast(created_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.certificate_requests WHERE requester_id=?1 OR reviewer_id=?1)
		AND NOT EXISTS(SELECT 1 FROM main.alert_clearances WHERE user_id=?1)
		AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers WHERE cast(actor AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.notification_outbox WHERE cast(actor AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.setup_guide WHERE cast(updated_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.device_requests WHERE cast(decided_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.csr_enrollments WHERE cast(requested_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.acmes_profiles WHERE cast(created_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.scep_profiles WHERE cast(created_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.scep_challenges WHERE cast(created_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.scep_requests WHERE cast(decided_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main') WHERE parent='users' COLLATE NOCASE)
		AND NOT EXISTS(SELECT 1 FROM main.approvals WHERE cast(created_by AS TEXT)=?1 OR cast(revoked_by AS TEXT)=?1
			OR cast(used_by AS TEXT)=?1 OR typeof(objects)<>'text' OR NOT json_valid(objects) OR instr(objects,char(0))<>0)
		AND NOT EXISTS(SELECT 1 FROM main.approvals p JOIN main.json_each(p.objects) j
			WHERE lower(j.key)='confirmedby' GROUP BY p.id
			HAVING count(*)<>1 OR j.key<>'confirmedBy' OR j.type<>'text' OR j.atom=?1
				OR j.atom IS NOT json_extract(p.objects,'$.confirmedBy') COLLATE BINARY)
		FROM main.users WHERE cast(id AS TEXT) COLLATE NOCASE=?1 OR cast(username AS TEXT) COLLATE NOCASE=?4
		OR (cast(idp_tenant AS TEXT) COLLATE NOCASE=?2 AND cast(idp_subject AS TEXT) COLLATE NOCASE=?3)`
	var ok bool
	if ct.QueryRowContext(ctx, clean, b.UserID, b.IDPTenant, b.IDPSubject, l.out.User.Username, store.Ms(l.cells.Created)).Scan(&ok) != nil || !ok {
		return 0, store.ErrConflict
	}
	return l.activated, nil
}
