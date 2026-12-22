package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
)

// Replay account changes against stable IDs. An extra row cannot become a
// tenant member merely because it has a well-formed password verifier.
type splitAccount struct {
	name, role                   string
	disabled, retired, directory bool
}
type splitAccounts map[string]splitAccount

func splitAccountStart(ctx context.Context, tx *sql.Tx) (splitAccounts, bool) {
	var id, name string
	if tx.QueryRowContext(ctx, `SELECT u.id,u.username FROM main.users u JOIN main.audit_log e
 ON e.actor=u.id AND e.object_id=u.id WHERE e.action='bootstrap.used' AND e.outcome='ok'
 AND u.idp_subject='' ORDER BY e.seq LIMIT 1`).Scan(&id, &name) != nil || !splitAdminID(id, "usr_") {
		return nil, false
	}
	return splitAccounts{id: {name: name, role: "admin"}}, true
}

func (accounts splitAccounts) change(actor, action, id, detail string) bool {
	a, exists := accounts[id]
	if a.directory && action != "user.enabled" && action != "user.disabled" {
		return false
	}
	if !splitAdminID(id, "usr_") || a.retired || (id == actor) != (action == "user.change_password") {
		return false
	}
	expected := map[string]string{"username": a.name}
	switch action {
	case "user.created", "user.change_role":
		var d struct{ Username, Role string }
		if json.Unmarshal([]byte(detail), &d) != nil || d.Username == "" || (action == "user.created") == exists {
			return false
		}
		switch d.Role {
		case "admin", "operator", "viewer", "scoped", "requester":
		default:
			return false
		}
		if exists {
			expected["previous_role"] = a.role
		} else {
			a.name = d.Username
			expected["username"] = a.name
		}
		a.role = d.Role
		expected["role"] = a.role
	default:
		if !exists {
			return false
		}
		switch action {
		case "user.retire":
			a.disabled, a.retired = true, true
		case "user.disabled", "user.enabled":
			a.disabled = action == "user.disabled"
		case "user.reset_password", "user.change_password":
		default:
			return false
		}
	}
	if detail != jsonString(expected) {
		return false
	}
	accounts[id] = a
	return true
}

func (accounts splitAccounts) match(ctx context.Context, tx *sql.Tx) bool {
	rows, err := tx.QueryContext(ctx, `SELECT id,username,CASE WHEN request_only=1 THEN 'requester' WHEN team_only=1 THEN 'scoped' ELSE role END,disabled,retired
  ,idp_subject<>'' FROM main.users WHERE idp_login='' AND ((idp_subject='' AND idp_tenant='' AND directory_verified_ms IS NULL)
 OR (idp_subject<>'' AND username='`+identitysource.Directory+`:'||idp_tenant||':'||idp_subject AND password_hash='' AND retired=0))`)
	if err != nil {
		return false
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id string
		var got splitAccount
		if rows.Scan(&id, &got.name, &got.role, &got.disabled, &got.retired, &got.directory) != nil || accounts[id] != got {
			return false
		}
		n++
	}
	return n == len(accounts) && rows.Err() == nil
}

// The platform has its own journal. Check its complete membership projection
// against the preparing actor and the initial tenant at both Q and A.
func splitPlatformAccounts(ctx context.Context, tx *sql.Tx, counts map[string]int) bool {
	var tenant, actor string
	var users, members int
	if tx.QueryRowContext(ctx, `SELECT object_id,actor,(SELECT count(*) FROM main.users),
 (SELECT count(*) FROM main.tenant_members) FROM main.audit_log WHERE seq=2 AND action='access.prepared'`).Scan(&tenant, &actor, &users, &members) != nil ||
		CheckAccountMigrationPlatform(ctx, tx, tenant, actor) != nil || !migrationCounts(ctx, tx, counts, true) {
		return false
	}
	counts["users"], counts["tenant_members"] = users, members
	return true
}
