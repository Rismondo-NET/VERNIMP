package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"
)

// SplitAccessProjectionSHA256 fingerprints the account projection in a
// combined reader or writer. Recompute in the writer before changing the source.
// This is neither authority to act nor a digest of the whole migration. Valid
// verifier replacements are deliberately invisible; check staged users separately.
func SplitAccessProjectionSHA256(ctx context.Context, tx *sql.Tx, installationID, adminID string) (string, error) {
	if CheckSplitAdministrator(ctx, tx, installationID, adminID) != nil {
		return "", ErrConflict
	}

	// v1 is a stream of compact JSON records, each terminated by one LF. Field
	// order, names, escaping and row order are part of the versioned format.
	// Include disabled and retired identities. Retired users get no membership;
	// scoped/requester flags refine viewer. Only non-secret fields enter the hash.
	header := struct {
		Rule, InstallationID, AdminID string
		Users                         int64
	}{Rule: "local-single-platform-admin-v1", InstallationID: installationID, AdminID: adminID}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.users
		HAVING count(*)=count(DISTINCT username COLLATE BINARY)`).Scan(&header.Users); err != nil || header.Users < 1 {
		return "", ErrConflict
	}
	var expanded bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sign_in_settings) OR
 EXISTS(SELECT 1 FROM main.users WHERE role='admin' AND disabled=0 AND retired=0 AND id<>?)`, adminID).Scan(&expanded); err != nil {
		return "", ErrConflict
	}
	if expanded {
		header.Rule = "active-administrators-v2"
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	if enc.Encode(header) != nil {
		return "", ErrConflict
	}
	const query = `SELECT id,username,display_name,created_ms,role,disabled,retired,team_only,request_only,
		typeof(role)='text' AND typeof(disabled)='integer' AND typeof(retired)='integer'
		AND typeof(team_only)='integer' AND typeof(request_only)='integer'
		FROM main.users ORDER BY id COLLATE BINARY`
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return "", ErrConflict
	}
	defer rows.Close()
	var previous string
	var count int64
	for rows.Next() {
		var user struct {
			ID, Username, DisplayName                string
			CreatedMS                                int64
			Role                                     string
			Disabled, Retired, TeamOnly, RequestOnly int
		}
		var typed bool
		if rows.Scan(&user.ID, &user.Username, &user.DisplayName, &user.CreatedMS, &user.Role,
			&user.Disabled, &user.Retired, &user.TeamOnly, &user.RequestOnly, &typed) != nil || !typed ||
			!splitAdminID(user.ID, "usr_") || user.ID <= previous || !utf8.ValidString(user.DisplayName) ||
			!utf8.ValidString(user.Username) || !utf8.ValidString(user.Role) || enc.Encode(user) != nil {
			return "", ErrConflict
		}
		previous = user.ID
		count++
	}
	if rows.Err() != nil || count != header.Users || ctx.Err() != nil {
		return "", ErrConflict
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
