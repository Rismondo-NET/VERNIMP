package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLRevocationAction always denotes open work, never a completion.
const SAMLRevocationAction = "directory.saml_revocation"

// SAMLRevocationReason describes evidence at the original platform decision.
type SAMLRevocationReason string

const (
	SAMLRevokeLost       SAMLRevocationReason = "assignment_lost"
	SAMLRevokeChanged    SAMLRevocationReason = "role_changed"
	SAMLRevokeBlocked    SAMLRevocationReason = "account_blocked"
	SAMLRevokeIncomplete SAMLRevocationReason = "incomplete"
	SAMLRevokeUnresolved SAMLRevocationReason = "unresolved_generation"
	SAMLRevokeReconcile  SAMLRevocationReason = "reconcile"
)

// Keep the writer's exact five-key JSON representation for canonical readback.
type samlIntentDetail struct {
	CorrelationID string               `json:"correlationId"`
	Generation    int                  `json:"generation"`
	PreviousRole  authz.Role           `json:"previousRole"`
	Reason        SAMLRevocationReason `json:"reason"`
	TenantID      string               `json:"tenantId"`
}

func (d samlIntentDetail) fields() map[string]any {
	return map[string]any{"tenantId": d.TenantID, "generation": d.Generation,
		"correlationId": d.CorrelationID, "previousRole": string(d.PreviousRole), "reason": string(d.Reason)}
}

func (d samlIntentDetail) valid() bool {
	if !samlInternalID(d.TenantID, "tenant_") || !samlInternalID(d.CorrelationID, "pair_") || d.Generation < 1 {
		return false
	}
	switch d.Reason {
	case SAMLRevokeLost, SAMLRevokeChanged:
		return authz.ValidAccountRole(d.PreviousRole)
	case SAMLRevokeBlocked, SAMLRevokeIncomplete, SAMLRevokeUnresolved:
		return d.PreviousRole == ""
	case SAMLRevokeReconcile:
		return d.PreviousRole == "" || authz.ValidAccountRole(d.PreviousRole)
	default:
		return false
	}
}

func samlInternalID(id, prefix string) bool {
	hex, ok := strings.CutPrefix(id, prefix)
	return ok && len(hex) == 24 && strings.Trim(hex, "0123456789abcdef") == ""
}

// Only assignment_lost says the assignment disappeared under the locked
// policy. Even an equal role cannot establish that cell team rights are safe.
func (d samlAssignmentDelta) revocationReason() SAMLRevocationReason {
	switch d.Change {
	case samlAssignmentLost:
		return SAMLRevokeLost
	case samlRoleChanged:
		return SAMLRevokeChanged
	case samlAccountBlocked:
		return SAMLRevokeBlocked
	case samlIncomplete:
		return SAMLRevokeIncomplete
	case samlUnresolved:
		return SAMLRevokeUnresolved
	case samlNoPriorGrant, samlAssigned, samlRetained:
		return SAMLRevokeReconcile
	default:
		return ""
	}
}

// One open obligation per selected generation of an existing account. Neither
// a later batch nor the failed sign-in closes any of these. Empty previousRole
// means no positive prior role established, not historical absence of access.
func (s *Service) samlRevocationIntentsTx(ctx context.Context, tx *sql.Tx, userID string, deltas []samlAssignmentDelta) error {
	if len(deltas) == 0 || !samlInternalID(userID, "usr_") {
		return store.ErrConflict
	}
	correlation := store.NewID("pair")
	for _, d := range deltas {
		detail := samlIntentDetail{CorrelationID: correlation, TenantID: d.Target.TenantID, Generation: d.Target.Generation,
			PreviousRole: d.Before.Role, Reason: d.revocationReason()}
		if !detail.valid() || (detail.Reason == SAMLRevokeReconcile && (d.Change == samlRetained) != (detail.PreviousRole != "")) {
			return store.ErrConflict
		}
		e := audit.Event{Actor: "system", Action: SAMLRevocationAction, ObjectType: "user", ObjectID: userID, Outcome: "intended",
			Detail: detail.fields()}
		if err := s.appendSAMLDecisionTx(ctx, tx, e); err != nil {
			return err
		}
	}
	return nil
}

// AppendTx can return nil for an ignored INSERT. Require exactly the expected
// next row in this writer, including the denial, before allowing commit. The
// audit writer owns hashing; this local readback is not chain verification.
func (s *Service) appendSAMLDecisionTx(ctx context.Context, tx *sql.Tx, e audit.Event) error {
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM main.audit_log`).Scan(&seq); err != nil {
		return err
	}
	detail, err := json.Marshal(e.Detail)
	if err != nil {
		return err
	}
	if err := s.Audit.AppendTx(ctx, tx, e); err != nil {
		return err
	}
	var exact bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
		WHERE seq=?+1 AND seq=(SELECT max(seq) FROM main.audit_log)
		AND actor=? AND action=? AND object_type=? AND object_id=? AND outcome=? AND detail=?)`,
		seq, e.Actor, e.Action, e.ObjectType, e.ObjectID, e.Outcome, string(detail)).Scan(&exact); err != nil {
		return err
	}
	if !exact {
		return store.ErrConflict
	}
	return nil
}
