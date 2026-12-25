package store

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// ProfileApproval is a live approval that names a CA or DNS profile or one of
// the certificates of a CA.
type ProfileApproval struct {
	ID, Action    string
	OfCertificate bool // it names only a certificate
}

// ProfileApprovals checks both formats of the objects column. An unreadable
// live approval might name this profile and must hold it until reviewed.
func ProfileApprovals(ctx context.Context, tx *sql.Tx, typ, id string, now time.Time) ([]ProfileApproval, error) {
	// An issuance approval can name only the certificate. Resolve such
	// references against this same transaction before changing its issuer.
	certificates := map[string]bool{}
	if typ == "ca_profile" {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM certificates WHERE ca_profile_id=?", id)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var cert string
			if err := rows.Scan(&cert); err != nil {
				return nil, err
			}
			certificates[cert] = true
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,kind,action,objects,ca_profile_id,certificate_id FROM approvals
		WHERE state='active' AND superseded_by='' AND `+LiveApprovalExpiry+` ORDER BY created_ms,id`, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProfileApproval
	for rows.Next() {
		var a ProfileApproval
		var kind, objects, ca, cert string
		if err := rows.Scan(&a.ID, &kind, &a.Action, &objects, &ca, &cert); err != nil {
			return nil, err
		}
		refs, ok := approvalRefs(kind, a.Action, objects)
		if !ok || (typ == "ca_profile" && ca == id) || slices.Contains(refs, approvalRef{Type: typ, ID: id}) {
			out = append(out, a)
			continue
		}
		if certificates[cert] || slices.ContainsFunc(refs, func(r approvalRef) bool { return r.Type == "certificate" && certificates[r.ID] }) {
			a.OfCertificate = true
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

func SetDNSZones(ctx context.Context, tx *sql.Tx, id string, zones []string) error {
	_, err := tx.ExecContext(ctx, "UPDATE dns_profiles SET zones=? WHERE id=?", jsonString(zones), id)
	return err
}

// DeleteUnusedDNSProfile also removes superseded credentials for this ID.
func DeleteUnusedDNSProfile(ctx context.Context, tx *sql.Tx, id, purpose string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM dns_profiles WHERE id=?", id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM secrets WHERE object_id=? AND purpose=?", id, purpose)
	return err
}

// DeleteUnusedCAProfile is only for an unregistered ACME or unused AD CS
// profile. No issuing keys, templates or order history are removed.
func DeleteUnusedCAProfile(ctx context.Context, tx *sql.Tx, id, eabPurpose string) error {
	for _, stmt := range []string{
		"DELETE FROM adcs_profile_agents WHERE ca_profile_id=?",
		"DELETE FROM adcs_profiles WHERE ca_profile_id=?",
		"DELETE FROM private_acme_profiles WHERE ca_profile_id=?",
		"DELETE FROM ca_profiles WHERE id=?",
	} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM secrets WHERE object_id=? AND purpose=?", id, eabPurpose)
	return err
}
