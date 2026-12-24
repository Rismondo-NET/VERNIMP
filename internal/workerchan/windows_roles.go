package workerchan

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// One canonical representation for the poll header, the comparison on save
// and the audit log. Empty retains local policy. "-" explicitly grants none.
var windowsRoleNames = append([]string{HTTPSysAppBinding, "iis", "ldaps", "rdgw", "rdp_listener", "rds_role", "sstp", "winrm_https"}, serviceRoles()...)

func validWindowsRoles(value string) bool {
	if value == "-" {
		return true
	}
	if value == "" || len(value) > 256 {
		return false
	}
	prev := ""
	for _, kind := range strings.Split(value, "+") {
		if kind <= prev || !slices.Contains(windowsRoleNames, kind) {
			return false
		}
		prev = kind
	}
	return true
}

// ExtraWindowsRolesHeader carries the granted roles that a server before worker
// 1.1.40 would refuse in Vernimp-Windows-Roles. Such a server ignores it.
const ExtraWindowsRolesHeader = "Vernimp-Windows-Extra-Roles"

// AddExtraWindowsRoles returns one report from the two headers of a poll.
func AddExtraWindowsRoles(report, extra string) (string, error) {
	src, roles, ok := strings.Cut(report, ":")
	if !ok || extra != HTTPSysAppBinding || !validWindowsRoles(roles) || strings.HasPrefix(roles, HTTPSysAppBinding) {
		return "", ErrInvalid
	}
	if roles == "-" {
		return src + ":" + extra, nil
	}
	return src + ":" + extra + "+" + roles, nil
}

// rolesForPayload leaves out the roles that the polling agent does not know.
// It would refuse the whole answer for one of them.
func (h Host) rolesForPayload() string {
	roles := strings.Split(h.WindowsRoles, "+")
	known := slices.DeleteFunc(roles, func(role string) bool { return !h.knowsRole(role) })
	if len(known) == 0 {
		return "-"
	}
	return strings.Join(known, "+")
}

// rolesBlocked is the report of a host whose own rules forbid every delivery.
const rolesBlocked = "blocked"

func validRoleReport(p AgentPoll) bool {
	if p.WindowsRoleReport == "" {
		return true
	}
	if p.Linux != nil || !updates.Newer(p.WindowsPayloadVersion, "1.1.34") {
		return false
	}
	if p.WindowsRoleReport == rolesBlocked {
		return true
	}
	src, roles, _ := strings.Cut(p.WindowsRoleReport, ":")
	return (src == "local" || src == "managed") && validWindowsRoles(roles)
}

func (h Host) roleCapable() bool {
	return h.Linux == nil && h.WindowsRoleReport != "" && h.WindowsRoleReport != rolesBlocked
}

func (h Host) allowsWindowsRole(kind string) bool {
	if h.Linux != nil || !slices.Contains(windowsRoleNames, kind) {
		return true
	}
	if h.WindowsRoleReport == rolesBlocked {
		return false
	}
	if h.WindowsRoles == "" {
		// The host's own rules apply. Say no early where it reported them. They
		// never allow a service with a selection of its own: only the console does.
		if consoleRole(kind) {
			return false
		}
		_, local, reported := strings.Cut(h.WindowsRoleReport, ":")
		return rolePayload(kind) == "" || !reported || slices.Contains(strings.Split(local, "+"), kind)
	}
	return h.roleCapable() && validWindowsRoles(h.WindowsRoles) && slices.Contains(strings.Split(h.WindowsRoles, "+"), kind)
}

// A shared Windows registration can change a second service. Require
// both roles before import and before any selection, including rollback.
func (h Host) allowsWindowsBinding(kind string, params map[string]string) bool {
	if !h.allowsWindowsRole(kind) {
		return false
	}
	switch {
	case kind == SSTPBinding && params[SSTPOwnerOption] == SSTPOwnerShared,
		kind == RDSRoleBinding && params["role"] == "RDWebAccess":
		return h.allowsWindowsRole("iis")
	case kind == RDSRoleBinding && params["role"] == "RDRedirector":
		return h.allowsWindowsRole("rdp_listener")
	}
	return true
}

// AddedWindowsRoles is what the new list of roles allows beyond the saved one.
// Roles that only the host's own rules allowed count as added: the first save
// puts the console in charge of them.
func (h Host) AddedWindowsRoles(roles string) ([]string, error) {
	if h.Linux != nil || !validWindowsRoles(roles) {
		return nil, ErrInvalid
	}
	saved := append(strings.Split(h.WindowsRoles, "+"), "-")
	return slices.DeleteFunc(strings.Split(roles, "+"), func(role string) bool { return slices.Contains(saved, role) }), nil
}

// SetWindowsRoles changes only the service selectors. It neither enables
// delivery nor replays a job. Refuse changes during writes, including rollback.
func (c *Channel) SetWindowsRoles(ctx context.Context, actor, id, roles, previous, report string, admit func(*sql.Tx, Host) error) (Host, error) {
	var out Host
	if !validWindowsRoles(roles) || admit == nil {
		return out, ErrInvalid
	}
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := ready(ctx, tx); err != nil {
			return err
		}
		added, err := h.AddedWindowsRoles(roles)
		if err != nil {
			return ErrConflict
		}
		// Removing previously saved grants is safe even if a local veto or a
		// downgrade prevents the agent from accepting a new selection.
		fewer := h.WindowsRoles != "" && len(added) == 0
		if !h.active(c.Clock.Now()) || h.ConnectionID == "" || h.Mode != ModeDeliver || (!h.roleCapable() && !fewer) ||
			slices.ContainsFunc(added, func(role string) bool { return !h.knowsRole(role) }) ||
			h.WindowsRoles != previous || h.WindowsRoleReport != report || roles == previous {
			return ErrConflict
		}
		var busy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE `+hostWrites+` AND state IN ('offered','leased'))`, id).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrConflict
		}
		if err := admit(tx, h.Host); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE worker_hosts SET windows_roles=? WHERE id=?", roles, id); err != nil {
			return err
		}
		out = h.Host
		out.WindowsRoles = roles
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.roles_changed", ObjectType: "worker_host", ObjectID: id, Detail: map[string]any{"from": previous, "to": roles, "reported": report}})
	})
	return out, err
}
