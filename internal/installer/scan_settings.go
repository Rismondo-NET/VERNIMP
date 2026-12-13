package installer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// Keep the formats of both install-state and server-settings readable by
// earlier installers. A missing record means that this installation predates
// tracking the inventory policy, not that its existing list should be empty.
const scanSettingsPath = configDir + "/scan-settings.json"

// An omitted answer leaves the policy alone. Only an explicit [] clears it.
type scanEntries []string

func (l *scanEntries) UnmarshalJSON(raw []byte) error {
	var entries []string
	if *l != nil || json.Unmarshal(raw, &entries) != nil || entries == nil {
		return errors.New("scan_allow_cidrs must be a single array of addresses or networks")
	}
	*l = entries
	return nil
}

type scanSettings struct {
	ScanAllowCIDRs scanEntries `json:"scan_allow_cidrs"`
}

type scanChange struct {
	Only bool     `json:"only,omitempty"`
	From []string `json:"from"`
	To   []string `json:"to"`
}

func normalizedScan(entries []string) ([]string, error) {
	for _, entry := range entries {
		if strings.Contains(entry, "%") {
			return nil, errors.New("scan_allow_cidrs does not support IPv6 zone identifiers")
		}
	}
	list, err := netguard.ParseAddressList(entries)
	if err != nil {
		// The parser quotes its input, which may contain a secret.
		return nil, errors.New("scan_allow_cidrs takes only IP addresses and CIDR networks")
	}
	// A mapped IPv6 /128 rendered as a bare address would be reparsed as
	// IPv4. Never turn a prefix into a different permission when saving it.
	canonical := list.Strings()
	roundTrip, err := netguard.ParseAddressList(canonical)
	if err != nil || !slices.Equal(roundTrip.Prefixes, list.Prefixes) {
		return nil, errors.New("scan_allow_cidrs cannot preserve an IPv4-mapped IPv6 address. Enter an IPv4 address instead")
	}
	return canonical, nil
}

func (c *command) readScanSettings() ([]string, error) {
	raw, err := c.host.readTrusted(scanSettingsPath, maxManifest, rootPrivate("the scan settings record is not a root-owned private file"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record scanSettings
	if decode(raw, &record) != nil || record.ScanAllowCIDRs == nil {
		return nil, errors.New("the scan settings record is invalid")
	}
	if _, err := normalizedScan(record.ScanAllowCIDRs); err != nil {
		return nil, err
	}
	return record.ScanAllowCIDRs, nil
}

func (c *command) writeScanSettings(entries []string) error {
	data := jsonFile(scanSettings{ScanAllowCIDRs: append([]string{}, entries...)})
	if len(data) > maxManifest {
		return errors.New("the scan settings record exceeds its size limit")
	}
	return c.host.write(scanSettingsPath, data, 0o600, rootOwner)
}

func showScan(entries []string) string {
	if _, err := normalizedScan(entries); err != nil {
		return "(invalid list, values hidden)"
	}
	return fmt.Sprintf("%q", entries)
}

func (c *command) showScanChange(before, after []string) {
	c.say("  before: scan_allow_cidrs %s\n  after: scan_allow_cidrs %s\n", showScan(before), showScan(after))
	c.say("Only include addresses authorized by their owner for read-only certificate inventory. This host policy grants no device access.\n")
}

func (c *command) scanDrift(current []string) bool {
	recorded, err := c.readScanSettings()
	if err != nil {
		c.say("Drift: %s: %v\n", scanSettingsPath, err)
		return true
	}
	if _, err := normalizedScan(current); err != nil {
		c.say("Drift: %s: %v\n", configPath, err)
		return true
	}
	if recorded == nil && len(current) == 0 {
		return false
	}
	if recorded == nil {
		c.say("scan_allow_cidrs %s is unrecorded. Use reconfigure --adopt to record the existing configuration.\n", showScan(current))
	} else if !slices.Equal(current, recorded) {
		c.say("Drift: %s: scan_allow_cidrs is %s, recorded %s\n", configPath, showScan(current), showScan(recorded))
		return true
	} else {
		c.say("scan_allow_cidrs %s (read-only certificate inventory)\n", showScan(current))
	}
	return false
}
