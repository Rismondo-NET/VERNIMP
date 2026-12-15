package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RequestHost checks the original authenticated peer again at submission time.
// The console's hostname hint must never select the recipient.
func (c *Channel) RequestHost(ctx context.Context, q store.Querier, p Peer) (Host, error) {
	h, err := c.peer(ctx, q, p)
	return h.Host, err
}

// ValidRequestDestination restricts a request to a hint for this platform.
func ValidRequestDestination(platform, destination string) bool {
	switch destination {
	case "auto":
	case "windows_store", "windows_ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role":
		if platform != "windows" {
			return false
		}
	case "nginx", "tomcat", "openclaw", "files":
		if platform != "linux" {
			return false
		}
	default:
		return false
	}
	return true
}

// WindowsRequestDestinations reads the latest inventory inside the same
// transaction as the policy check and submission. Only request hints cross
// the channel, never service selectors or certificate details.
func WindowsRequestDestinations(ctx context.Context, q store.Querier, id string) ([]string, error) {
	choices := []string{"auto"}
	p, err := store.GetWindowsDestinationPolicy(ctx, q, id)
	if err != nil || !p.AllowsSuggestion() {
		return choices, err
	}
	choices = append(choices, WindowsStoreBinding)
	var raw []byte
	// Use the inventory's empty binding so the host/kind/binding index
	// can read the newest entry directly even after many inspections.
	err = q.QueryRowContext(ctx, `SELECT COALESCE(json_extract(result,'$.discovery.coverage'),'{}')
 FROM worker_observations WHERE host_id=? AND kind=? AND binding='' ORDER BY rowid DESC LIMIT 1`, id, Inventory).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return choices, nil
	}
	if err != nil {
		return nil, err
	}
	var coverage map[string]string
	if err = json.Unmarshal(raw, &coverage); err != nil {
		return nil, err
	}
	for _, kind := range []string{"ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role"} {
		switch coverage[kind] {
		case "read", "partial", "truncated":
			if kind == LDAPSBinding {
				kind = "windows_ldaps"
			}
			choices = append(choices, kind)
		}
	}
	return choices, nil
}
