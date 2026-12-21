package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const platformSAMLUnlocked = "directory.saml_platform_unlocked"

// TenantSAMLSubject pins the directory object, never a display name. An
// explicit null, empty string or duplicate must not select policy replacement.
type TenantSAMLSubject string

func (id *TenantSAMLSubject) UnmarshalJSON(raw []byte) error {
	var value string
	if *id != "" || json.Unmarshal(raw, &value) != nil || !entraid.ValidID(value) || value != strings.ToLower(value) {
		return store.ErrConflict
	}
	*id = TenantSAMLSubject(value)
	return nil
}

// An enabled bit alone is insufficient. A release must cite the most recent
// refusal, and be the direct successor of the corresponding policy epoch.
func platformSAMLReleased(ctx context.Context, q store.Querier, id string) bool {
	const query = `WITH denial AS (
 SELECT seq,hash FROM main.audit_log WHERE CAST(object_id AS TEXT)=?1
 AND action='session.sign_in' AND object_type='user' AND outcome='denied' ORDER BY seq DESC LIMIT 1
 )
 SELECT NOT EXISTS(SELECT 1 FROM denial) OR 1=(
 SELECT count(*) FROM denial d JOIN main.audit_log r ON r.seq>d.seq
 JOIN main.audit_log c ON c.seq=r.seq-1 AND c.actor=r.actor
 WHERE r.action=?2 AND r.object_type='user' AND r.object_id=?1 AND r.outcome='ok'
 AND json_extract(r.detail,'$.denialSeq')=d.seq AND json_extract(r.detail,'$.denialHash')=d.hash
 AND c.action='directory.saml_platform_configured' AND c.object_type='platform' AND c.outcome='ok'
 AND json_extract(c.detail,'$.active')=1 AND json_extract(c.detail,'$.version')=json_extract(r.detail,'$.version'))`
	var released bool
	return q.QueryRowContext(ctx, query, id, platformSAMLUnlocked).Scan(&released) == nil && released
}

// Unlock only a withdrawn registration. Keep its immutable identity and grant
// commitments; no snapshot or session is issued here. The next assertion must
// establish the very same grant after the new epoch, just as on key rotation.
func (f *Federation) unlockTenantSAML(ctx context.Context, tx *sql.Tx, actor string, cfg store.SignInSettings, in TenantSAMLConfig, head audit.Head) error {
	s := f.Service
	if in.Disable || in.Groups != nil || in.EntityID != "" || in.SigningCertificate != "" ||
		!cfg.Active || cfg.TenantID != in.TenantID || cfg.Roles == nil || ValidateSplitSAMLSettings(cfg, f.RedirectURI, s.Clock) != nil {
		return store.ErrConflict
	}
	instance, _, err := store.GetInstance(ctx, tx)
	if err != nil {
		return store.ErrConflict
	}
	work, err := SAMLRevocationWorkTx(ctx, tx, instance, head)
	if err != nil || len(work) != 0 {
		return store.ErrConflict
	}
	u, err := store.GetUserByIdentity(ctx, tx, in.TenantID, string(in.UnlockSubject))
	if err != nil || !u.Disabled || u.IDPTenant != in.TenantID || u.IDPSubject != string(in.UnlockSubject) || u.IDPSubject != strings.ToLower(u.IDPSubject) {
		return store.ErrConflict
	}
	u.Disabled = false
	if !IsSplitSAMLUser(u) {
		return store.ErrConflict
	}
	if _, err := platformSAMLRegistration(ctx, tx, instance, u, false); err != nil {
		return store.ErrConflict
	}
	now := store.T(store.Ms(s.Clock.Now()))
	const refusal = `SELECT seq,hash,detail FROM main.audit_log
 WHERE seq=(SELECT max(seq) FROM main.audit_log WHERE CAST(object_id AS TEXT)=?1 AND action='session.sign_in' AND object_type='user')
 AND object_id=?1 AND actor='anonymous' AND outcome='denied' AND ts_ms<=?2
 AND seq>(SELECT max(seq) FROM main.audit_log WHERE object_id=?1 AND action='session.sign_in' AND actor=?1 AND outcome='ok')
 AND seq>coalesce((SELECT max(seq) FROM main.audit_log WHERE object_id=?1 AND action=?3),0)
 AND NOT EXISTS(SELECT 1 FROM main.sessions WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups WHERE CAST(user_id AS TEXT)=?1)
 AND EXISTS(SELECT 1 FROM main.users WHERE id=?1 AND disabled=1 AND directory_verified_ms IS NULL)`
	var seq int64
	var hash, detail string
	expected, err := json.Marshal(map[string]any{"method": SourceDirectory, "for": PurposeSignIn, "reason": entraid.NoRole})
	if err != nil || now.Before(cfg.Updated) || tx.QueryRowContext(ctx, refusal, u.ID, store.Ms(now), platformSAMLUnlocked).Scan(&seq, &hash, &detail) != nil || string(expected) != detail {
		return store.ErrConflict
	}

	// Every pending or claimed exchange, even an already verified response,
	// is fenced by ConfigVersion. Revoke existing directory access atomically.
	cfg.Version++
	cfg.Updated = now
	if f.saveTenantSAML(ctx, tx, cfg) != nil {
		return store.ErrConflict
	}
	e := audit.Event{Actor: actor, Action: platformSAMLUnlocked, ObjectType: "user", ObjectID: u.ID, Outcome: audit.OutcomeOK,
		Detail: map[string]any{"denialSeq": seq, "denialHash": hash, "version": cfg.Version}}
	var before, after int64
	if tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&before) != nil ||
		s.appendSAMLDecisionTx(ctx, tx, platformSAMLConfigured(actor, cfg, len(cfg.Roles.Groups))) != nil ||
		store.SetUserDisabled(ctx, tx, u.ID, false) != nil || s.appendSAMLDecisionTx(ctx, tx, e) != nil ||
		tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&after) != nil || after-before != 3 ||
		!cleanPlatformSAMLAccount(ctx, tx, u) || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil {
		return store.ErrConflict
	}
	got, err := store.GetUser(ctx, tx, u.ID)
	if err != nil || !reflect.DeepEqual(got, u) {
		return store.ErrConflict
	}
	return nil
}
