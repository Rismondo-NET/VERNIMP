package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLReconcileExpectation is private operational input, not a wire format.
// Pin Account and Generation from the independently checked migration, not
// from a lookup miss or the intent. Bind the pre-claim PendingFlow to that
// account's verified exchange outside this reader: the denial has no flow ID.
// Authenticate the committed Head and Intent independently of the snapshot.
type SAMLReconcileExpectation struct {
	Account     store.SplitSAMLAccount `json:"-"`
	Generation  SAMLCellGeneration     `json:"-"`
	Head        audit.Head             `json:"-"`
	Intent      SAMLRevocationIntent   `json:"-"`
	PendingFlow store.SignInFlow       `json:"-"`
}

// CheckSAMLReconcileTx checks only the first tenant's single open obligation
// after a migrated account's first denied sign-in. Requires generation one,
// no previous platform events for this account and no other sign-in flow.
// The caller holds the fences and supplies a fresh query-only platform
// transaction after commit, verifying file, schema and freshness. A match
// neither establishes cell state nor completes work, admits a session or
// permits a blocked-account receipt.
func CheckSAMLReconcileTx(ctx context.Context, tx *sql.Tx, expected SAMLReconcileExpectation) error {
	a, key, i := expected.Account, expected.Generation, expected.Intent
	if ctx == nil || ctx.Err() != nil || tx == nil || a.State != store.SplitSAMLAccountEnabled ||
		!entraid.ValidID(a.IDPTenant) || !entraid.ValidID(a.IDPSubject) || a.UserID != i.UserID ||
		key.Generation != 1 || key != i.SAMLCellGeneration || i.Reason != SAMLRevokeReconcile || i.PreviousRole != "" ||
		i.Seq < 2 || i.Seq != expected.Head.Seq-1 {
		return store.ErrConflict
	}
	// Reuse the full chain, reader, platform identity and registry checks.
	// Even earlier work for another generation cannot be dropped here.
	rows, err := ReadSAMLRevocationReceiptsTx(ctx, tx, key.PlatformInstanceID, expected.Head)
	if err != nil || len(rows) != 1 || rows[0].Observed || rows[0].Work.Intent != i {
		return store.ErrConflict
	}
	target := rows[0].Work.Target
	latest, err := store.LatestSchemaVersion()
	if err != nil || target.SchemaVersion != latest || target.State != SAMLTargetActive || !target.Default || target.SAMLCellGeneration != key {
		return store.ErrConflict
	}
	version, err := store.SchemaVersion(ctx, tx)
	if err != nil || version != latest || !expected.deniedReconcile(ctx, tx) || !failedSAMLExchange(ctx, tx, expected.PendingFlow, a.IDPTenant) ||
		!samlReconcileAccount(ctx, tx, a) || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

// Require the exact writer's denial immediately after the intent, at the
// actual end. A matching reason alone also occurs for other assignment deltas.
func (e SAMLReconcileExpectation) deniedReconcile(ctx context.Context, tx *sql.Tx) bool {
	detail, err := json.Marshal(map[string]any{"method": SourceDirectory, "for": PurposeSignIn,
		"reason": entraid.Internal, "cell": "unreconciled"})
	if err != nil {
		return false
	}
	// Direct preparation starts at access.prepared; the offline coordinator
	// prefixes it with platform.preparing. Neither event certifies migration.
	const prefix = `SELECT (SELECT count(*) FROM main.tenants)=1
		AND (SELECT count(*) FROM main.audit_log WHERE action='access.prepared')=1
		AND EXISTS(SELECT 1 FROM main.audit_log p JOIN main.tenants t ON p.object_id=t.id
			JOIN main.users u ON u.id=?1 WHERE p.action='access.prepared' AND p.seq<?2
			AND p.seq=1+(SELECT count(*) FROM main.audit_log WHERE action='platform.preparing')
			AND typeof(p.ts_ms)='integer' AND p.ts_ms BETWEEN 1 AND ?3 AND p.detail='{}'
			AND u.created_ms<=p.ts_ms AND t.created_ms<=p.ts_ms AND t.state_ms<=?3
			AND p.object_type='tenant' AND p.outcome='ok'
			AND p.actor IN (SELECT id FROM main.users WHERE idp_subject='' AND idp_tenant=''))
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE action='platform.preparing' AND NOT
			(seq=1 AND actor='system' AND object_type='instance' AND object_id=?4 AND outcome='ok' AND detail='{}'))
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE seq<?2 AND
			(CAST(actor AS TEXT)=?1 OR CAST(object_id AS TEXT)=?1))`
	var ok bool
	created := store.Ms(e.PendingFlow.Created)
	if tx.QueryRowContext(ctx, prefix, e.Account.UserID, e.Intent.Seq, created, e.Generation.PlatformInstanceID).Scan(&ok) != nil || !ok {
		return false
	}
	const suffix = `SELECT (SELECT count(*) FROM main.audit_log)=?
		AND EXISTS(SELECT 1 FROM main.audit_log i JOIN main.audit_log d ON d.seq=i.seq+1
			WHERE i.seq=? AND i.ts_ms>=? AND d.ts_ms>=i.ts_ms AND d.ts_ms<? AND typeof(d.ts_ms)='integer'
			AND d.actor='anonymous' AND d.action='session.sign_in' AND d.object_type='user' AND d.object_id=?
			AND d.outcome=? AND d.detail COLLATE BINARY=? AND d.prev_hash=i.hash AND d.hash=?)`
	return tx.QueryRowContext(ctx, suffix, e.Head.Rows, e.Intent.Seq, created, store.Ms(e.PendingFlow.Expires),
		e.Account.UserID, audit.OutcomeDenied, string(detail), e.Head.Hash).Scan(&ok) == nil && ok
}

// Both readers require the exact anonymous pending exchange transformed only
// into a terminal refusal. The caller binds it to the independently known user.
func failedSAMLExchange(ctx context.Context, tx *sql.Tx, f store.SignInFlow, tenant string) bool {
	return exactSAMLExchanges(ctx, tx, f, tenant, nil)
}

// Only the staged Viewer path can supply the exact second, claimed sign-in.
// Both rows must independently match and together exhaust all sign-ins.
func exactSAMLExchanges(ctx context.Context, tx *sql.Tx, original store.SignInFlow, tenant string, next *store.SignInFlow) bool {
	count := 1
	if next != nil {
		count++
		if original.ID == next.ID || original.StateHash == original.BindingHash ||
			original.StateHash == next.StateHash || original.BindingHash == next.BindingHash ||
			original.StateHash == next.BindingHash || original.BindingHash == next.StateHash || next.BindingHash == next.StateHash ||
			!exactSAMLSignIn(ctx, tx, *next, tenant, store.FlowExchanging, count) {
			return false
		}
	}
	return exactSAMLSignIn(ctx, tx, original, tenant, store.FlowFailed, count)
}

func exactSAMLSignIn(ctx context.Context, tx *sql.Tx, f store.SignInFlow, tenant, state string, count int) bool {
	return exactSAMLRow(ctx, tx, f, tenant, state, count, sql.NullInt64{})
}

func exactSAMLRow(ctx context.Context, tx *sql.Tx, f store.SignInFlow, tenant, state string, count int, signed sql.NullInt64) bool {
	if signed.Valid != (state == store.FlowUsed) || !samlInternalID(f.ID, "sfl_") || f.State != store.FlowPending || f.Purpose != PurposeSignIn ||
		f.UserID != "" || f.SessionHash != "" || f.Request != "" || f.RequestHash != "" || f.Result != "" ||
		f.Problem != "" || !f.AuthTime.IsZero() || f.ConfigVersion < 1 || store.Ms(f.Created) <= 0 ||
		!f.Expires.Equal(f.Created.Add(SignInFlowLifetime)) || len(f.StateHash) != 64 || len(f.BindingHash) != 64 ||
		strings.Trim(f.StateHash+f.BindingHash, "0123456789abcdef") != "" {
		return false
	}
	cfg, err := store.GetSignInSettings(ctx, tx)
	if err != nil || cfg.Protocol != store.SignInProtocolSAML || !cfg.Active || cfg.TenantID != tenant ||
		cfg.Version != f.ConfigVersion || cfg.SAMLEntityID == "" {
		return false
	}
	credential, _ := activeCredential(cfg)
	if credential == "" || credential != f.CredentialID {
		return false
	}
	f.State = state
	if signed.Valid {
		f.AuthTime = store.T(signed.Int64)
	}
	if state == store.FlowFailed {
		f.Problem = entraid.Internal
	}
	got, err := store.GetSignInFlow(ctx, tx, f.ID)
	if err != nil || got != f {
		return false
	}
	// GetSignInFlow decodes timestamps and byte strings. Also check their
	// storage classes and exclude any competing sign-in or ambiguous key.
	const query = `SELECT (SELECT count(*) FROM main.sign_in_settings)=1
		AND EXISTS(SELECT 1 FROM main.sign_in_settings WHERE id=1 AND active=1 AND typeof(version)='integer'
			AND typeof(tenant_id)='text' AND typeof(protocol)='text' AND typeof(saml_entity_id)='text'
			AND typeof(saml_signing_certificate)='text' AND tested_subject='' AND tested_ms IS NULL
			AND tested_secret_id='' AND tested_redirect_uri='' AND client_id='' AND secret_id='' AND certificate_pem=''
			AND pending_secret_id='' AND pending_certificate_pem='')
		AND (SELECT count(*) FROM main.sign_in_flows WHERE CAST(id AS TEXT)=?1 OR CAST(state_hash AS TEXT)=?2
			OR CAST(binding_hash AS TEXT)=?3 OR CAST(purpose AS TEXT)=?4)=?5
		AND EXISTS(SELECT 1 FROM main.sign_in_flows WHERE id=?1 AND state_hash=?2 AND binding_hash=?3 AND purpose=?4
			AND user_id='' AND session_hash='' AND request='' AND request_hash='' AND result=''
			AND auth_time_ms IS ?6 AND typeof(auth_time_ms)=typeof(?6)
			AND typeof(state)='text' AND typeof(problem)='text' AND typeof(credential_id)='text'
			AND typeof(config_version)='integer' AND typeof(created_ms)='integer' AND typeof(expires_ms)='integer')`
	var ok bool
	return tx.QueryRowContext(ctx, query, f.ID, f.StateHash, f.BindingHash, f.Purpose, count, signed).Scan(&ok) == nil && ok
}

// Only the exact enabled migration placeholder is eligible. Count equivalent
// non-text keys too, both for identity uniqueness and for absence of grants.
func samlReconcileAccount(ctx context.Context, tx *sql.Tx, a store.SplitSAMLAccount) bool {
	const query = `SELECT (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
		AND name IN ('users','sign_in_settings','sign_in_flows','tenant_members','platform_verified_groups',
			'verified_team_groups','team_member_sources','sessions','approvals','mcp_tokens','schema_migrations'))=11
		AND (SELECT count(*) FROM main.users WHERE CAST(id AS TEXT)=?1 OR CAST(username AS TEXT)=?4 OR
			(CAST(idp_tenant AS TEXT)=?2 AND CAST(idp_subject AS TEXT)=?3))=1
		AND EXISTS(SELECT 1 FROM main.users WHERE id=?1 AND idp_tenant=?2 AND idp_subject=?3 AND username COLLATE BINARY=?4
			AND disabled=0 AND retired=0 AND role='viewer' AND request_only=1 AND team_only=0
			AND typeof(created_ms)='integer' AND password_hash='' AND idp_login='' AND display_name='' AND directory_verified_ms IS NULL)
		AND NOT EXISTS(SELECT 1 FROM main.tenant_members WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.team_member_sources WHERE CAST(principal AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.sessions WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.approvals WHERE CAST(created_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens WHERE CAST(user_id AS TEXT)=?1 OR CAST(created_by AS TEXT)=?1)`
	var ok bool
	return tx.QueryRowContext(ctx, query, a.UserID, a.IDPTenant, a.IDPSubject,
		SourceDirectory+":"+a.IDPTenant+":"+a.IDPSubject).Scan(&ok) == nil && ok
}
