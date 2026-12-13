package proxmox

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

var indexedACMEDomain = regexp.MustCompile(`^acmedomain[0-9]+$`)

func (c *client) checkACMERenewal(ctx context.Context, node string) error {
	if c.product != ve {
		return nil
	}
	var config map[string]json.RawMessage
	if err := c.get(ctx, apiRoot+"/nodes/"+node+"/config", &config); err != nil {
		return err
	}
	renewing := remote.Errorf(remote.Conflict,
		"this node renews its own certificate through ACME. Remove its ACME domains or manage it outside VERNIMP")
	for key := range config {
		if indexedACMEDomain.MatchString(key) {
			return renewing
		}
	}
	// Older configurations store domains in the same property string as the
	// account. A configured account alone does not enable node renewal.
	if raw, ok := config["acme"]; ok {
		var legacy string
		if err := json.Unmarshal(raw, &legacy); err != nil || string(raw) == "null" {
			return remote.Errorf(remote.Terminal, "Proxmox did not report a valid node ACME configuration")
		}
		for property := range strings.SplitSeq(legacy, ",") {
			key, domains, _ := strings.Cut(property, "=")
			if strings.TrimSpace(key) == "domains" && strings.TrimSpace(domains) != "" {
				return renewing
			}
		}
	}
	return nil
}
