package store

import "context"

// SCEPProfileIDs lists every SCEP profile of a tenant database.
func SCEPProfileIDs(ctx context.Context, q Querier) ([]string, error) {
	return texts(ctx, q, "SELECT id FROM scep_profiles ORDER BY id")
}

// RegistrationProfiles names the SCEP profiles that answer devices with the
// certificate.
func RegistrationProfiles(ctx context.Context, q Querier, certificate string) ([]string, error) {
	return texts(ctx, q, `SELECT name FROM scep_profiles WHERE json_extract(policy,'$.registrationCertificateId')=? ORDER BY name`, certificate)
}
