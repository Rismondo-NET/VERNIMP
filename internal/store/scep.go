package store

import (
	"context"
	"strings"
)

// SCEPProfileIDs lists every SCEP profile of a tenant database.
func SCEPProfileIDs(ctx context.Context, q Querier) ([]string, error) {
	return texts(ctx, q, "SELECT id FROM scep_profiles ORDER BY id")
}

// RegistrationProfiles names the SCEP profiles that answer devices with the
// certificate.
func RegistrationProfiles(ctx context.Context, q Querier, certificate string) ([]string, error) {
	return texts(ctx, q, `SELECT name FROM scep_profiles WHERE json_extract(policy,'$.registrationCertificateId')=? ORDER BY name`, certificate)
}

// RegistrationProfile is an enrollment profile that answers devices with a
// certificate of the inventory.
type RegistrationProfile struct {
	ID, Name string
	Protocol string // "scep" or "est"
}

// RegistrationProfilesOf reads them for several certificates at once.
func RegistrationProfilesOf(ctx context.Context, q Querier, certificateIDs []string) (map[string][]RegistrationProfile, error) {
	rows, err := q.QueryContext(ctx, `SELECT json_extract(policy,'$.registrationCertificateId'),id,name,COALESCE(NULLIF(json_extract(policy,'$.protocol'),''),'scep') FROM scep_profiles
		WHERE json_extract(policy,'$.registrationCertificateId') IN (SELECT value FROM json_each(?)) ORDER BY name,id`, jsonString(certificateIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]RegistrationProfile{}
	for rows.Next() {
		var certificate string
		var p RegistrationProfile
		if err := rows.Scan(&certificate, &p.ID, &p.Name, &p.Protocol); err != nil {
			return nil, err
		}
		out[certificate] = append(out[certificate], p)
	}
	return out, rows.Err()
}

// RegistrationKeyStays says why the private key of a certificate goes nowhere
// else, or "". Whoever has it can read what devices send to the profile, their
// challenges included. The text names no profile: a team may not see one.
func RegistrationKeyStays(ctx context.Context, q Querier, certificate string) (string, error) {
	profiles, err := RegistrationProfilesOf(ctx, q, []string{certificate})
	if err != nil || len(profiles[certificate]) == 0 {
		return "", err
	}
	return strings.ToUpper(profiles[certificate][0].Protocol) + " devices enroll with this certificate, and its private key reads their requests. The key stays in VERNIMP", nil
}
