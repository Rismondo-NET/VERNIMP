package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type IssuingRevocation struct {
	VersionID       string     `json:"versionId"`
	CertificateID   string     `json:"certificateId"`
	CertificateName string     `json:"certificateName"`
	Generation      int        `json:"generation"`
	Serial          string     `json:"serial"`
	ReasonCode      int        `json:"reasonCode"`
	RevokedAt       time.Time  `json:"revokedAt"`
	PublishedAt     *time.Time `json:"publishedAt,omitempty"`
	CRLStatus       string     `json:"crlStatus"`
	CRLNumber       int64      `json:"crlNumber,omitempty"`
}

func issuingRevocationView(r store.IssuingRevocation, now time.Time) IssuingRevocation {
	out := IssuingRevocation{VersionID: r.VersionID, CertificateID: r.CertificateID, CertificateName: r.CertificateName,
		Generation: r.Generation, Serial: r.Serial, ReasonCode: r.ReasonCode, RevokedAt: r.Revoked, CRLStatus: "pending"}
	if !r.Published.IsZero() {
		out.CRLStatus, out.CRLNumber, out.PublishedAt = "published", r.CRLNumber, &r.Published
	} else if !now.Before(r.NotAfter) {
		out.CRLStatus = "expired"
	}
	return out
}

func (s *Service) issuingRevocationScope(ctx context.Context, q store.Querier, caID, versionID string) (approval.Scope, store.IssuingRevocationTarget, error) {
	target, err := store.GetIssuingRevocationTarget(ctx, q, versionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && target.CAProfileID != caID) {
		return approval.Scope{}, target, invalid("choose a certificate version issued by this VERNIMP CA")
	}
	if err != nil {
		return approval.Scope{}, target, err
	}
	ca, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return approval.Scope{}, target, err
	}
	anchorErr := s.Environments.CheckCAProfile(ctx, q, ca)
	production := ca.Source == store.CASourceVernimp && errors.Is(anchorErr, authz.ErrEnvironment)
	if anchorErr != nil && !production {
		return approval.Scope{}, target, anchorErr
	}
	return approval.Scope{Action: approval.ActionCARevoke, Version: versionID, Certificate: target.CertificateID, CAProfile: caID, CAProduction: production}, target, nil
}

func (a Acting) RevokeIssuingVersion(ctx context.Context, caID, versionID string, reason int, restoreRevocation bool) (IssuingRevocation, error) {
	if err := a.allow(authz.Manage); err != nil {
		return IssuingRevocation{}, err
	}
	return a.s.recordIssuingRevocation(ctx, a.who.ID, caID, versionID, reason, restoreRevocation)
}

func (s *Service) doRevokeIssuingVersion(ctx context.Context, actor, caID, versionID string, reason int) (IssuingRevocation, error) {
	return s.recordIssuingRevocation(ctx, actor, caID, versionID, reason, false)
}

func (s *Service) recordIssuingRevocation(ctx context.Context, actor, caID, versionID string, reason int, restoreRevocation bool) (IssuingRevocation, error) {
	if err := s.checkUpdateHold(); err != nil {
		return IssuingRevocation{}, err
	}
	switch reason {
	case 0, 1, 2, 3, 4, 5, 9, 10:
	default:
		return IssuingRevocation{}, invalid("select a permanent X.509 revocation reason")
	}
	var r store.IssuingRevocation
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		// Serialize the local record with acknowledgement. The scheduler alone
		// publishes CRLs and stays paused throughout restore quarantine.
		held, err := backup.Quarantined(ctx, tx)
		if err != nil {
			return err
		}
		if held && !restoreRevocation {
			return fmt.Errorf("%w: %w", ErrConflict, backup.QuarantineError())
		}
		if !held && restoreRevocation {
			return conflictf("restore revocations can only be recorded during restore quarantine")
		}
		scope, target, err := s.issuingRevocationScope(ctx, tx, caID, versionID)
		if err != nil {
			return err
		}
		r, err = store.GetIssuingRevocation(ctx, tx, versionID)
		if err == nil {
			if r.ReasonCode != reason {
				return conflictf("this version was already revoked with a different reason")
			}
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		now := s.Clock.Now()
		if !now.Before(target.NotAfter) {
			return conflictf("this version has expired")
		}
		if _, err := s.Approvals.Admit(ctx, tx, scope, actor, "version:"+versionID); err != nil {
			return err
		}
		r = store.IssuingRevocation{IssuingRevocationTarget: target, ReasonCode: reason, Revoked: now}
		if err := store.RecordIssuingRevocation(ctx, tx, r); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "version.revocation_recorded",
			ObjectType: "certificate", ObjectID: target.CertificateID, Detail: map[string]any{
				"version": versionID, "ca_profile": caID, "generation": target.Generation, "reason_code": reason,
				"restore_revocation": restoreRevocation,
			}})
	})
	if err != nil {
		return IssuingRevocation{}, err
	}
	return issuingRevocationView(r, s.Clock.Now()), nil
}

func (a Acting) ListIssuingRevocations(ctx context.Context, caID string) ([]IssuingRevocation, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	q := a.s.DB.SQL()
	if _, err := store.IssuingCAKind(ctx, q, caID); err != nil {
		return nil, err
	}
	rows, err := store.ListIssuingRevocations(ctx, q, caID)
	if err != nil {
		return nil, err
	}
	now := a.s.Clock.Now()
	out := make([]IssuingRevocation, 0, len(rows))
	for _, row := range rows {
		out = append(out, issuingRevocationView(row, now))
	}
	return out, nil
}
