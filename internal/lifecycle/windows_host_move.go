package lifecycle

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

// Keep both group IDs in the confirmed change. A stale selection must never
// move the enrollment out of a different group, even at the same revision.
type WindowsHostMove struct {
	HostID      string `json:"hostId"`
	FromGroupID string `json:"fromGroupId"`
	ToGroupID   string `json:"toGroupId"`
}

func (v AccessPolicyView) validateWindowsHostMove(c *AccessChange) error {
	m := c.Move
	if m == nil || c.Group != nil || c.Enabled != nil || c.HostID != "" || c.Choice != "" ||
		m.HostID == "" || m.FromGroupID == "" || m.ToGroupID == "" || m.FromGroupID == m.ToGroupID {
		return invalid("choose one Windows host, its current group and a different destination group")
	}
	if !v.Requests.Enabled {
		return conflictf("enable certificate requests before moving a host")
	}
	var member, destination bool
	for _, g := range v.WindowsGroups {
		switch g.ID {
		case m.FromGroupID:
			member = slices.Contains(g.HostIDs, m.HostID)
		case m.ToGroupID:
			destination = true
		}
	}
	if !member || !destination {
		return conflictf("the host or group selection is out of date. Refresh the page and review the move again")
	}
	for _, h := range v.WindowsHosts {
		if h.ID == m.HostID && h.Eligible {
			return nil
		}
	}
	return conflictf("only active Windows computers with an unexpired enrollment can move. Refresh the list of computers")
}

func (a Acting) moveWindowsHost(ctx context.Context, tx *sql.Tx, m WindowsHostMove, revision int64) error {
	// Never clear membership or rewrite either group's other members.
	result, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET destination_group_id=?
		WHERE id=? AND destination_group_id=?`, m.ToGroupID, m.HostID, m.FromGroupID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return conflictf("the host membership changed. Refresh the page and review the move again")
	}
	detail := map[string]any{"feature": "moveWindowsHost", "revision": revision, "fromGroupId": m.FromGroupID, "toGroupId": m.ToGroupID}
	approval.ConfirmationDetail(ctx, detail)
	return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "access.configure", ObjectType: "worker_host", ObjectID: m.HostID, Detail: detail})
}
