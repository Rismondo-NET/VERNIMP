package lifecycle

import (
	"context"
	"database/sql"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// These are disjoint sets of enrolled computers, independent of user teams.
// Membership follows the enrollment ID, never a hostname or a display name.
type WindowsDestinationGroup struct {
	ID      string   `json:"id,omitempty"`
	Name    string   `json:"name"`
	Choice  string   `json:"choice"`
	HostIDs []string `json:"hostIds"`
}

type WindowsDestinationHost struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Environment string `json:"environment"`
	Choice      string `json:"choice"`
	Eligible    bool   `json:"eligible"`
}

func (v *AccessPolicyView) loadWindowsGroups(ctx context.Context, q store.Querier, now time.Time) error {
	v.WindowsGroups = []WindowsDestinationGroup{}
	v.WindowsHosts = []WindowsDestinationHost{}
	rows, err := q.QueryContext(ctx, `SELECT id,name,choice FROM windows_destination_groups ORDER BY name`)
	if err != nil {
		return err
	}
	groups := map[string]int{}
	for rows.Next() {
		g := WindowsDestinationGroup{HostIDs: []string{}}
		if err := rows.Scan(&g.ID, &g.Name, &g.Choice); err != nil {
			rows.Close()
			return err
		}
		groups[g.ID] = len(v.WindowsGroups)
		v.WindowsGroups = append(v.WindowsGroups, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// A restore suspends an identity without changing its stored active state.
	// Recheck expiry when saving even if the policy revision has not changed.
	// Keep inactive members visible for removal.
	rows, err = q.QueryContext(ctx, `SELECT id,hostname,environment,request_destination_choice,
		state='active' AND suspension_reason='' AND expires_ms>? AND linux_scope='' AND agent_version<>'' AS eligible,
		COALESCE(destination_group_id,'')
		FROM worker_hosts WHERE eligible OR destination_group_id IS NOT NULL ORDER BY hostname,id`, store.Ms(now))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var h WindowsDestinationHost
		var id string
		if err := rows.Scan(&h.ID, &h.Hostname, &h.Environment, &h.Choice, &h.Eligible, &id); err != nil {
			return err
		}
		v.WindowsHosts = append(v.WindowsHosts, h)
		if i, ok := groups[id]; ok {
			g := &v.WindowsGroups[i]
			g.HostIDs = append(g.HostIDs, h.ID)
		}
	}
	return rows.Err()
}

var windowsGroupName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$`)

func (v AccessPolicyView) validateWindowsGroup(c *AccessChange) error {
	g := c.Group
	if g == nil || c.Enabled != nil || c.HostID != "" || c.Choice != "" {
		return invalid("provide a Windows host group without a server or host setting")
	}
	if !v.Requests.Enabled {
		return conflictf("enable certificate requests before changing groups of computers")
	}
	var old *WindowsDestinationGroup
	assigned := map[string]string{}
	for i := range v.WindowsGroups {
		row := &v.WindowsGroups[i]
		if row.ID == g.ID {
			old = row
		} else if strings.EqualFold(row.Name, g.Name) {
			return conflictf("choose a unique group name")
		}
		for _, id := range row.HostIDs {
			assigned[id] = row.ID
		}
	}
	if g.ID != "" && old == nil {
		return store.ErrNotFound
	}
	if c.Feature == "removeWindowsGroup" {
		if old == nil || g.Name != "" || g.Choice != "" || g.HostIDs != nil {
			return invalid("provide only the group ID for removal")
		}
		if len(old.HostIDs) != 0 {
			return conflictf("remove the hosts from this group before deleting it")
		}
		return nil
	}
	if g.HostIDs == nil || !windowsGroupName.MatchString(g.Name) || strings.TrimSpace(g.Name) != g.Name ||
		(g.Choice != "admin" && g.Choice != "host") {
		return invalid("provide a group name, a destination choice and the complete host list")
	}
	eligible := map[string]bool{}
	for _, h := range v.WindowsHosts {
		eligible[h.ID] = h.Eligible
	}
	seen := map[string]bool{}
	for _, id := range g.HostIDs {
		if id == "" || seen[id] {
			return invalid("provide each host ID exactly once")
		}
		seen[id] = true
		if owner := assigned[id]; owner != "" {
			if owner != g.ID {
				return conflictf("use Move computer in the current group to change groups")
			}
		} else if !eligible[id] {
			return conflictf("only active Windows computers with an unexpired enrollment can join a group. Refresh the list of computers")
		}
	}
	if old != nil && g.Name == old.Name && g.Choice == old.Choice && len(old.HostIDs) == len(g.HostIDs) {
		for _, id := range old.HostIDs {
			if !seen[id] {
				return nil
			}
		}
		return conflictf("this group already has those settings")
	}
	return nil
}

func (a Acting) saveWindowsGroup(ctx context.Context, tx *sql.Tx, before AccessPolicyView, change AccessChange) error {
	g := *change.Group
	detail := map[string]any{"feature": change.Feature, "revision": before.Revision + 1}
	for _, row := range before.WindowsGroups {
		if row.ID == g.ID {
			detail["before"] = row
		}
	}
	if change.Feature == "removeWindowsGroup" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM windows_destination_groups WHERE id=?", g.ID); err != nil {
			return err
		}
	} else {
		if g.ID == "" {
			g.ID = store.NewID("wdg")
			if _, err := tx.ExecContext(ctx, "INSERT INTO windows_destination_groups(id,name,choice) VALUES(?,?,?)", g.ID, g.Name, g.Choice); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, "UPDATE windows_destination_groups SET name=?,choice=? WHERE id=?", g.Name, g.Choice, g.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE worker_hosts SET destination_group_id=NULL WHERE destination_group_id=?", g.ID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET destination_group_id=? WHERE id IN (SELECT value FROM json_each(?))`,
			g.ID, store.JSONString(g.HostIDs)); err != nil {
			return err
		}
		detail["after"] = g
	}
	approval.ConfirmationDetail(ctx, detail)
	return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "access.configure", ObjectType: "windows_destination_group", ObjectID: g.ID, Detail: detail})
}
