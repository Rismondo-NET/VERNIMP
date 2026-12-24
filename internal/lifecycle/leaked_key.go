package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A leaked private key is one mark on the key. It keeps every version that has
// the key from being delivered and keeps an alert open until these are revoked or
// expired. The certificate page derives the steps from it.

// ReportLeakedKey marks the private key of versionID. It revokes and orders
// nothing by itself.
func (a Acting) ReportLeakedKey(ctx context.Context, certificateID, versionID string) error {
	return a.changeLeakedKey(ctx, certificateID, "certificate.key_leaked", func(ctx context.Context, tx *sql.Tx) (map[string]any, error) {
		if err := a.s.checkLeakedKind(ctx, tx, certificateID); err != nil {
			return nil, err
		}
		versions, err := store.ListVersions(ctx, tx, certificateID)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(versions, func(v store.Version) bool { return v.ID == versionID })
		if i < 0 {
			return nil, store.ErrNotFound
		}
		key, err := leafKey(versions[i])
		if err != nil {
			return nil, err
		}
		var numbers []int
		for _, v := range versions {
			if other, err := leafKey(v); err != nil {
				return nil, err
			} else if other != key {
				continue
			}
			numbers = append(numbers, v.Number)
		}
		return map[string]any{"key": key, "versions": numbers}, store.MarkLeaked(ctx, tx, certificateID, key, a.who.ID, a.s.Clock.Now())
	})
}

// WithdrawLeakedKey takes the marks of the certificate back.
func (a Acting) WithdrawLeakedKey(ctx context.Context, certificateID string) error {
	return a.changeLeakedKey(ctx, certificateID, "certificate.key_leak_withdrawn", func(ctx context.Context, tx *sql.Tx) (map[string]any, error) {
		n, err := store.UnmarkLeaked(ctx, tx, certificateID)
		if err == nil && n == 0 {
			err = conflictf("no private key of this certificate is marked as leaked")
		}
		return map[string]any{"keys": n}, err
	})
}

func (a Acting) changeLeakedKey(ctx context.Context, certificateID, action string, change func(context.Context, *sql.Tx) (map[string]any, error)) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		detail, err := change(ctx, tx)
		if err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "certificate", ObjectID: certificateID, Detail: detail})
	})
	if err != nil {
		return err
	}
	return a.s.checkLeakedKeys(ctx)
}

func leafKey(v store.Version) (string, error) {
	key, err := store.LeafKey(v.LeafPEM)
	if err != nil {
		return "", conflictf("the saved certificate of version %d cannot be read", v.Number)
	}
	return key, nil
}

// checkLeakedKind refuses a certificate whose private key and renewal belong to
// somebody else: the page has no steps for it.
func (s *Service) checkLeakedKind(ctx context.Context, q store.Querier, certificateID string) error {
	cert, err := store.GetCertificate(ctx, q, certificateID)
	if err != nil {
		return err
	}
	source, err := acmeserver.CertificateSource(ctx, q, certificateID)
	if err != nil {
		return err
	}
	ca, err := store.GetCAProfile(ctx, q, cert.CAProfileID)
	if err != nil {
		return err
	}
	if source.Source != "" || ca.Source == store.CASourceManual {
		return conflictf("the private key of this certificate is not managed here. Replace it where it was created, then revoke the old version")
	}
	return nil
}

// checkLeakedKeys opens an alert for each certificate with a leaked key that is
// still valid, and closes it when no such version is left. Nobody closes it by hand.
func (s *Service) checkLeakedKeys(ctx context.Context) error {
	marked, err := store.LeakedVersions(ctx, s.DB.SQL(), "", s.Clock.Now())
	if err != nil {
		return err
	}
	open := map[string]bool{}
	for _, l := range marked {
		open[l.CertificateID] = open[l.CertificateID] || l.Open
	}
	alerted, err := s.certificateAlerts(ctx, cause.LeakedKey)
	if err != nil {
		return err
	}
	var errs []error
	for id, valid := range open {
		if _, raised := alerted[id]; !valid || raised {
			continue
		}
		cert, err := store.GetCertificate(ctx, s.DB.SQL(), id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, s.Audit.RaiseAlert(ctx, s.DB.SQL(), "certificate", id, cause.LeakedKey, "The leaked key of "+cert.Name+" is still valid."))
	}
	for id := range alerted {
		if !open[id] {
			errs = append(errs, s.Audit.CloseAlert(ctx, s.DB.SQL(), "certificate", id, cause.LeakedKey))
		}
	}
	return errors.Join(errs...)
}

// certificateAlerts maps the certificates with an open alert of the condition to
// its message.
func (s *Service) certificateAlerts(ctx context.Context, condition string) (map[string]string, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT object_id,message FROM alerts WHERE object_type='certificate' AND condition=? AND state='open'`, condition)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	open := map[string]string{}
	for rows.Next() {
		var id, message string
		if err := rows.Scan(&id, &message); err != nil {
			return nil, err
		}
		open[id] = message
	}
	return open, rows.Err()
}
