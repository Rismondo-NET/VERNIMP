package workerchan

import (
	"context"
	"encoding/json"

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

// RequestDestinations lists the store and services the latest Windows
// inspection could read. Linux requests are hints for local policy review.
func (c *Channel) RequestDestinations(ctx context.Context, h Host) ([]string, error) {
	choices := []string{"auto"}
	switch h.BindingPlatform() {
	case "linux":
		return append(choices, "files", "nginx", "tomcat", "openclaw"), nil
	case "windows":
		choices = append(choices, WindowsStoreBinding)
		observations, err := c.Observations(ctx, h.ID)
		if err != nil {
			return nil, err
		}
		if observations.Inventory == nil {
			return choices, nil
		}
		var report struct {
			Discovery Discovery `json:"discovery"`
		}
		if err = json.Unmarshal(observations.Inventory.Result, &report); err != nil {
			return nil, err
		}
		for _, kind := range []string{"ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role"} {
			switch report.Discovery.Coverage[kind] {
			case "read", "partial", "truncated":
				if kind == LDAPSBinding {
					kind = "windows_ldaps"
				}
				choices = append(choices, kind)
			}
		}
	}
	return choices, nil
}
