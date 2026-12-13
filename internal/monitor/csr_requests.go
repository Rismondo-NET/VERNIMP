package monitor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrArchived = errors.New("restore the archived certificate before creating a signing request")

func (s *Service) GenerateCSR(ctx context.Context, actor, certificateID string) (Request, error) {
	db := s.DB.SQL()
	c, err := store.GetCertificate(ctx, db, certificateID)
	if err != nil {
		return Request{}, err
	}
	if c.Archived {
		return Request{}, ErrArchived
	}
	subject, err := loadSubject(ctx, db, certificateID)
	if err != nil {
		return Request{}, err
	}
	if pending, err := s.pendingRequest(ctx, db, certificateID); err != nil || pending != nil {
		if err != nil {
			return Request{}, err
		}
		return *pending, nil
	}
	csr, key, err := prepareCSR(pki.KeyPolicy(c.KeyPolicy), c.Names, subject)
	if err != nil {
		return Request{}, err
	}
	defer key.Zero()
	var out Request
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.GetCertificate(ctx, tx, certificateID)
		if err != nil {
			return err
		}
		if current.Archived {
			return ErrArchived
		}
		pending, err := s.pendingRequest(ctx, tx, certificateID)
		if err != nil {
			return err
		}
		if pending != nil {
			out = *pending
			return nil
		}
		out, err = s.saveCSR(ctx, tx, actor, certificateID, csr, key)
		return err
	})
	return out, err
}

func (s *Service) CancelCSR(ctx context.Context, actor, certificateID, requestID string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var keyID string
		err := tx.QueryRowContext(ctx, `DELETE FROM manual_certificate_requests WHERE id=? AND certificate_id=? AND version_id IS NULL
			RETURNING key_secret_id`, requestID, certificateID).Scan(&keyID)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := store.DeleteSecret(ctx, tx, keyID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=
			(SELECT id FROM versions WHERE certificate_id=? ORDER BY created_ms DESC,rowid DESC LIMIT 1) WHERE certificate_id=?`,
			certificateID, certificateID); err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "certificate", certificateID, cause.ManualCSRReady); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "manual.csr.cancelled", ObjectType: "certificate", ObjectID: certificateID,
			Detail: map[string]any{"request": requestID}})
	})
}
