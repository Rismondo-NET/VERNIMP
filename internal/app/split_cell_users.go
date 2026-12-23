package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Derive the expected credential-free rows from the verified combined snapshot.
// On the cell require the projection already applied, including empty verifiers.
// Platform credentials and grants are verified separately.
func splitCellUsersMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p splitrecovery.Prepared, projected bool) ([32]byte, error) {
	var zero [32]byte
	if tx == nil || installation == nil || p.Intent.AdminID == "" || ctx.Err() != nil {
		return zero, tenancy.ErrUnavailable
	}
	const query = `SELECT json_array(hex(id),hex(username),hex(display_name),created_ms,hex(role),disabled,retired,team_only,request_only,hex(idp_tenant),
		hex(idp_subject||CASE WHEN idp_login='' THEN '' ELSE char(10)||idp_login END)),
		id=?1 COLLATE BINARY, typeof(id)='text' AND typeof(username)='text' AND typeof(display_name)='text'
		AND typeof(created_ms)='integer' AND typeof(role)='text' AND typeof(disabled)='integer'
		AND typeof(retired)='integer' AND typeof(team_only)='integer' AND typeof(request_only)='integer'
		AND typeof(idp_tenant)='text' AND typeof(idp_subject)='text' AND typeof(idp_login)='text' AND (idp_login='' OR idp_tenant='ldap') AND (?2=0 OR directory_verified_ms IS NULL)
		AND typeof(password_hash)='text' AND (?2=0 OR password_hash='' COLLATE BINARY)
		FROM main.users ORDER BY id COLLATE BINARY`
	rows, err := tx.QueryContext(ctx, query, p.Intent.AdminID, projected)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer rows.Close()
	h := sha256.New()
	if json.NewEncoder(h).Encode(p) != nil {
		return zero, tenancy.ErrUnavailable
	}
	admins := 0
	for rows.Next() {
		var record []byte
		var named, valid bool
		if rows.Scan(&record, &named, &valid) != nil || !valid {
			return zero, tenancy.ErrUnavailable
		}
		if named {
			admins++
		}
		h.Write(record)
		h.Write([]byte{'\n'})
	}
	if rows.Err() != nil || admins != 1 || ctx.Err() != nil {
		return zero, tenancy.ErrUnavailable
	}
	mac, err := installation.MAC("offline split projected cell users v1", h.Sum(nil))
	defer clear(mac)
	if err != nil || len(mac) != len(zero) {
		return zero, tenancy.ErrUnavailable
	}
	return [32]byte(mac), nil
}
