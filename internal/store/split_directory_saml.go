package store

import (
	"context"
	"database/sql"
)

// SplitSAMLCompatibility describes stored settings, never permission to migrate.
type SplitSAMLCompatibility uint8

const (
	SplitSAMLUnknown         SplitSAMLCompatibility = iota // invalid input or unreadable inventory
	SplitSAMLNotActive                                     // no active SAML row; not a local-only verdict
	SplitSAMLActiveMixed                                   // other directory or issuer material remains
	SplitSAMLActiveBlocked                                 // incomplete, unresolved or no local administrator
	SplitSAMLActiveCandidate                               // requires independent authn and migration checks
)

// CheckSplitSAMLCompatibility classifies a caller-verified, fresh query-only
// Combined snapshot. A nil error means the classification succeeded, including
// Mixed and Blocked. Only ActiveCandidate merits further SAML checks.
// Supply authn.SourceDirectory, not a source selected by the database. Neither
// certificate/entity validity, a successful sign-in nor the protocol used by
// existing users can be established from this inventory. All split gates apply.
func CheckSplitSAMLCompatibility(ctx context.Context, source *sql.Tx, installationID, directorySource string) (SplitSAMLCompatibility, error) {
	var dirty, deferred bool
	if ctx == nil || ctx.Err() != nil || source == nil ||
		source.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		source.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred ||
		!inactiveCheck(ctx, source, `SELECT total_changes()=0`) {
		return SplitSAMLUnknown, ErrConflict
	}
	d, err := ReadSplitDirectory(ctx, source, installationID, directorySource)
	if err != nil || ctx.Err() != nil {
		return SplitSAMLUnknown, ErrConflict
	}
	switch d.Mode {
	case SplitDirectoryAbsent, SplitDirectorySAMLInactive, SplitDirectoryOIDCInactive, SplitDirectoryOIDCActive:
		return SplitSAMLNotActive, nil
	case SplitDirectorySAMLActive:
		// The inventory does not use the button label or update timestamp.
		// Check their storage without fetching the provider configuration.
		if !inactiveCheck(ctx, source, `SELECT typeof(login_label)='text' AND instr(login_label,char(0))=0
			AND typeof(updated_ms)='integer' AND updated_ms>0 FROM main.sign_in_settings WHERE id=1`) || ctx.Err() != nil {
			return SplitSAMLUnknown, ErrConflict
		}
		u := d.Unresolved
		if u.OIDCClient || u.OIDCCertificate || u.PendingOIDCCertificate || u.CurrentKeyRefs != 0 || u.PendingKeyRefs != 0 ||
			u.LDAPSettings || d.LDAPUsers != 0 || d.LDAPTeamSources != 0 || d.VerifiedLDAPGroups != 0 || d.OtherEntraUsers != 0 {
			return SplitSAMLActiveMixed, nil
		}
		// Even SAML-shaped test and flow markers remain unresolved. Never
		// whitelist a reference based on its spelling or infer a working login.
		if u != (SplitDirectoryUnresolved{}) || d.EnabledLocalAdmins == 0 {
			return SplitSAMLActiveBlocked, nil
		}
		return SplitSAMLActiveCandidate, nil
	default:
		return SplitSAMLUnknown, ErrConflict
	}
}
