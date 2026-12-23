package store

import (
	"context"
	"encoding/json"
)

// AccessWithdrawn is the audit entry of an account that lost a role. In the
// platform's log its detail names every tenant concerned with the role that is
// left there; in a tenant's log it says that the tenant has followed.
const AccessWithdrawn = "user.access_withdrawn"

// The condition of the index audit_tenant_catch_up, word for word.
const catchUpEntries = `action IN ('user.access_withdrawn','sign_in.configured','sign_in.activated','sign_in.deactivated','sign_in.removed')`

// TenantCatchUp is one entry of the platform's log that a tenant has to follow.
type TenantCatchUp struct {
	Actor, Action, ObjectType, ObjectID, Correlation string
	Detail                                           map[string]any
	// Role is what a withdrawal leaves in the tenant, empty for nothing.
	Role string
}

// TenantCatchUps lists what the platform has committed for a tenant and the
// tenant has not recorded, oldest first. The two logs are compared by the
// correlation of an entry, so a crash, a restart or a restored backup neither
// loses nor repeats one.
func TenantCatchUps(ctx context.Context, platform, cell Querier, tenant string) ([]TenantCatchUp, error) {
	recorded, err := platformList(ctx, cell, func(r platformRow) (string, error) {
		var id string
		err := r.Scan(&id)
		return id, err
	}, `SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE `+catchUpEntries+` AND outcome='ok' AND json_extract(detail,'$.correlationId') IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(recorded))
	for _, id := range recorded {
		known[id] = true
	}
	all, err := platformList(ctx, platform, func(r platformRow) (TenantCatchUp, error) {
		var c TenantCatchUp
		var detail string
		if err := r.Scan(&c.Actor, &c.Action, &c.ObjectType, &c.ObjectID, &c.Correlation, &detail, &c.Role); err != nil {
			return c, err
		}
		return c, json.Unmarshal([]byte(detail), &c.Detail)
	}, `SELECT actor,action,object_type,object_id,json_extract(detail,'$.correlationId'),detail,
			CASE action WHEN 'user.access_withdrawn' THEN (SELECT value FROM json_each(detail,'$.tenants') WHERE key=?1) ELSE '' END
		FROM audit_log WHERE `+catchUpEntries+` AND outcome='ok' AND json_extract(detail,'$.correlationId') IS NOT NULL
		AND CASE action WHEN 'user.access_withdrawn' THEN EXISTS(SELECT 1 FROM json_each(detail,'$.tenants') WHERE key=?1)
			ELSE json_extract(detail,'$.method')='ldap' AND json_extract(detail,'$.tenant')=?1 END
		ORDER BY seq`, tenant)
	if err != nil {
		return nil, err
	}
	var out []TenantCatchUp
	for _, c := range all {
		if !known[c.Correlation] {
			out = append(out, c)
		}
	}
	return out, nil
}

// LastLDAPVersion is the highest version that the settings of a directory ever
// had, or of the installation's directory with an empty tenant. The log keeps
// it when a connection is removed, so that a request made for the removed one
// never fits the next one.
func LastLDAPVersion(ctx context.Context, q Querier, tenant string) (version int64, err error) {
	err = q.QueryRowContext(ctx, `SELECT coalesce(max(json_extract(detail,'$.configVersion')),0) FROM audit_log
		WHERE `+catchUpEntries+` AND action<>'user.access_withdrawn' AND json_extract(detail,'$.method')='ldap'
		AND coalesce(json_extract(detail,'$.tenant'),'')=?`, tenant).Scan(&version)
	return version, err
}
