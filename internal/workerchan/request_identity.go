package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RequestHost checks the original authenticated peer again at submission time.
// The console's hostname hint must never select the recipient.
func (c *Channel) RequestHost(ctx context.Context, q store.Querier, p Peer) (Host, error) {
	h, err := c.peer(ctx, q, p)
	return h.Host, err
}

type requestKind struct{ coverage, destination string }

// windowsRequestKinds are the Windows bindings a request may name besides the
// store: the inventory coverage key that offers one, and the hint it becomes.
// The order is the order of the choices offered.
var windowsRequestKinds = []requestKind{
	{LDAPSBinding, "windows_ldaps"}, {"iis", "iis"}, {"rdp_listener", "rdp_listener"}, {"rdgw", "rdgw"},
	{WinRMHTTPSBinding, WinRMHTTPSBinding}, {SSTPBinding, SSTPBinding}, {RDSRoleBinding, RDSRoleBinding},
}

// ValidRequestDestination restricts a request to a hint for this platform.
func ValidRequestDestination(platform, destination string) bool {
	switch destination {
	case "auto":
		return true
	case "nginx", "tomcat", "openclaw", "files":
		return platform == "linux"
	}
	windows := destination == WindowsStoreBinding || slices.ContainsFunc(windowsRequestKinds, func(k requestKind) bool {
		return k.destination == destination
	})
	return windows && platform == "windows"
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
	return append(choices, observedRequestKinds(coverage)...), nil
}

// observedRequestKinds are the hints for the bindings an inventory read at
// least in part.
func observedRequestKinds(coverage map[string]string) []string {
	var out []string
	for _, k := range windowsRequestKinds {
		switch coverage[k.coverage] {
		case "read", "partial", "truncated":
			out = append(out, k.destination)
		}
	}
	return out
}
