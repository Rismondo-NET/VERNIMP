package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const proposalAge = 24 * time.Hour

// A newer inspection supersedes the whole selection, even after clock correction.
const inventoryByHost = `SELECT operation_id FROM worker_observations WHERE kind='inventory' AND binding='' AND host_id=`
const newestFirst = ` ORDER BY rowid DESC LIMIT 1`
const lastInventory = inventoryByHost + "?" + newestFirst

func recentInventory(now time.Time, ms int64) bool {
	age := now.Sub(store.T(ms))
	return age >= 0 && age <= proposalAge
}

// Optional poll hint. Failure withdraws this option only.
func proposalScope(ctx context.Context, q store.Querier, host string, now time.Time) string {
	var op string
	var ms int64
	if err := q.QueryRowContext(ctx, `SELECT operation_id,observed_ms FROM worker_observations WHERE operation_id=(`+lastInventory+`)`, host).Scan(&op, &ms); err != nil || !recentInventory(now, ms) {
		return ""
	}
	return requesttrack.Scope(host, op)
}

type DeviceProposal struct {
	Purpose     string     `json:"purpose"`
	Inventory   string     `json:"inventory"`
	ObservedAt  *time.Time `json:"observedAt,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Place       string     `json:"place,omitempty"`
}

func resolveProposal(raw []byte, host, operation, destination string, p requesttrack.Proposal) *DeviceProposal {
	var inv workerchan.InventoryResult
	if !p.Valid(destination) || json.Unmarshal(raw, &inv) != nil || inv.Discovery == nil {
		return nil
	}
	leaves := make([]string, len(inv.Certificates))
	for i, c := range inv.Certificates {
		leaves[i] = c.Fingerprint
	}
	uses := make([]requesttrack.Use, len(inv.Discovery.Uses))
	for i, u := range inv.Discovery.Uses {
		uses[i] = requesttrack.Use(u)
	}
	scope := requesttrack.Scope(host, operation)
	var found *DeviceProposal
	matches := 0
	requesttrack.Candidates(leaves, inv.Discovery.Coverage, uses, func(_ int, u requesttrack.Use, d string) {
		if d == destination && requesttrack.Selection(scope, d, u.Fingerprint, u.Place) == p.Selection {
			matches++
			found = &DeviceProposal{Purpose: p.Purpose, Place: u.Place, Fingerprint: u.Fingerprint}
		}
	})
	if matches != 1 {
		return nil
	}
	return found
}

func saveProposal(ctx context.Context, tx *sql.Tx, id, host, destination string, p requesttrack.Proposal, now time.Time) error {
	var op string
	var ms int64
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT operation_id,observed_ms,result FROM worker_observations WHERE operation_id=(`+lastInventory+`)`, host).Scan(&op, &ms, &raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err != nil || !recentInventory(now, ms) || resolveProposal(raw, host, op, destination, p) == nil {
		return conflictf("The selection does not match a recent inspection. Refresh the host inventory and select again.")
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO device_request_proposals(request_id,operation_id,purpose,selection) VALUES(?,?,?,?)", id, op, p.Purpose, p.Selection)
	return err
}
