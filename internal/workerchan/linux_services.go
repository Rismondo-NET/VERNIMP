package workerchan

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// LinuxServicesFeature asks a Linux agent for the services whose configuration
// names a certificate. It is offered like CertificateDetailsFeature: only on
// the lease of an explicit host inspection. An older agent ignores the token.
// An agent never sends the field to a server that did not name it.
const LinuxServicesFeature = "linux-services"

const (
	// MaxLinuxServicesBytes bounds the services of one report, encoded.
	MaxLinuxServicesBytes = 40 << 10
	MaxLinuxServices      = 64
	MaxLinuxServiceUses   = 128 // in one report
)

// LinuxServices is what the agent found in service configuration files. It is
// display text and a suggestion for a new consumer. It never authorizes a
// path, a unit or a command: the agent checks its own local scope again.
type LinuxServices struct {
	// Status is read, partial, truncated, unavailable or off. Off means that
	// the host administrator turned the inspection off.
	Status   string         `json:"status"`
	Services []LinuxService `json:"services"`
}

type LinuxService struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Unit is empty when none is loaded or when several match.
	Unit  string `json:"unit,omitempty"`
	State string `json:"state"` // running, stopped, absent or unknown
	// Reasons say what was not read. No reasons means everything was read.
	Reasons []string `json:"reasons,omitempty"`
	// Action is what a local grant for this service does: reload or restart.
	Action string `json:"action,omitempty"`
	// ConfigTest is false when the service has no command that tests its
	// configuration without starting it.
	ConfigTest bool `json:"config_test,omitempty"`
	// Check is how the console can verify the endpoint: tls, smtp_starttls,
	// postgresql_starttls, ftp_starttls, zabbix_tls, none or unsupported. None
	// means that a delivery is possible and never verified.
	Check string            `json:"check,omitempty"`
	Port  int               `json:"port,omitempty"` // the usual port
	Uses  []LinuxServiceUse `json:"uses"`
}

type LinuxServiceUse struct {
	Config      string          `json:"config,omitempty"`
	Line        int             `json:"line,omitempty"`
	Layout      string          `json:"layout"`
	State       string          `json:"state"`
	Certificate string          `json:"certificate,omitempty"`
	Key         string          `json:"key,omitempty"`
	Chain       string          `json:"chain,omitempty"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	CertFile    *LinuxFileOwner `json:"certificate_file,omitempty"`
	KeyFile     *LinuxFileOwner `json:"key_file,omitempty"`
	Names       []string        `json:"names,omitempty"`
	Port        int             `json:"port,omitempty"`
	Container   string          `json:"container,omitempty"`
	// Unit is what a binding names for this container, or for this one of
	// several configuration files that each have a unit.
	Unit string `json:"unit,omitempty"`
	// Kind is the binding kind that can deliver here, empty if none can.
	Kind string `json:"kind,omitempty"`
	// Blockers say what has to change before a delivery is possible.
	Blockers []string `json:"blockers,omitempty"`
}

type LinuxFileOwner struct {
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
	Mode string `json:"mode"`
}

var (
	linuxServiceID   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	linuxShownPath   = regexp.MustCompile(`^/[\x20-\x7e]{1,251}$`)
	linuxFileMode    = regexp.MustCompile(`^0[0-7]{3}$`)
	linuxContainer   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	linuxReasonNames = regexp.MustCompile(`^(variable|include_missing|file_unreadable|syntax|limit|relative_path|included_command|other_format|config_not_found|` +
		`key_unmatched|home_directory|external_source|path_characters)$`)
	linuxBlockerNames = regexp.MustCompile(`^(path_not_allowed|unit_not_allowed|owner_not_allowed|shared_directory|symbolic_link|directory_access|path_characters|file_extension|` +
		`java_keystore|nss_database|key_unknown|key_order|acme_client|unit_missing|separate_adapter|own_ca|container|container_name|container_managed|container_stopped|container_changed|container_copy|container_stop_timeout|no_unit_reload|unit_not_supported|no_live_check|unresolved)$`)
	linuxUseState  = regexp.MustCompile(`^(read|missing|unreadable|password_required|unsupported|no_certificate|issuer_first|unresolved)$`)
	linuxUseLayout = regexp.MustCompile(`^(separate|combined|pkcs12|jks|nss|unknown)$`)
)

// ShownPath reports whether a path from a configuration file can be part of a
// report. Delivery uses the narrower linuxbinding.Path.
func ShownPath(s string) bool { return linuxShownPath.MatchString(s) && path.Clean(s) == s }

func (f *LinuxFileOwner) valid() bool {
	return f == nil || f.UID >= 0 && f.UID <= 1<<31-1 && f.GID >= 0 && f.GID <= 1<<31-1 && linuxFileMode.MatchString(f.Mode)
}

func allMatch(values []string, limit int, pattern *regexp.Regexp) bool {
	return len(values) <= limit && !slices.ContainsFunc(values, func(s string) bool { return !pattern.MatchString(s) })
}

func (u LinuxServiceUse) valid() bool {
	for _, name := range []string{u.Config, u.Certificate, u.Key, u.Chain} {
		if name != "" && !ShownPath(name) {
			return false
		}
	}
	return u.Line >= 0 && u.Line <= 1<<20 && linuxUseLayout.MatchString(u.Layout) && linuxUseState.MatchString(u.State) &&
		optionalFingerprint(u.Fingerprint) && (u.Fingerprint == "" || u.Certificate != "") && u.CertFile.valid() && u.KeyFile.valid() &&
		len(u.Names) <= MaxDetailDNSNames && !slices.ContainsFunc(u.Names, func(s string) bool { return !validDetailDNSName(s) }) &&
		u.Port >= 0 && u.Port <= 65535 && (u.Container == "" || linuxContainer.MatchString(u.Container)) &&
		(u.Unit == "" || linuxbinding.Unit(u.Unit)) &&
		(u.Kind == "" || linuxbinding.Kind(u.Kind)) && allMatch(u.Blockers, 12, linuxBlockerNames)
}

// Valid lets the agent check its own report, so that one unexpected value
// costs the services and not the whole inventory.
func (s *LinuxServices) Valid() bool { return s.valid(true) }

func (s *LinuxServices) valid(offered bool) bool {
	if s == nil {
		return true
	}
	if !offered || s.Services == nil || len(s.Services) > MaxLinuxServices {
		return false
	}
	switch s.Status {
	case "read", "partial", "truncated":
	case "unavailable", "off":
		if len(s.Services) != 0 {
			return false
		}
	default:
		return false
	}
	seen, uses := map[string]bool{}, 0
	for _, x := range s.Services {
		if !linuxServiceID.MatchString(x.ID) || seen[x.ID] || x.Label == "" || !leafnames.ValidLabel(x.Label) || x.Unit != "" && !linuxbinding.Unit(x.Unit) ||
			!allMatch(x.Reasons, 16, linuxReasonNames) || x.Port < 0 || x.Port > 65535 || x.Uses == nil {
			return false
		}
		switch x.State {
		case "running", "stopped", "absent", "unknown":
		default:
			return false
		}
		switch x.Action {
		case "", "reload", "restart":
		default:
			return false
		}
		switch x.Check {
		case "", "tls", linuxbinding.SMTPStartTLS, linuxbinding.PostgreSQLStartTLS, linuxbinding.FTPStartTLS, linuxbinding.ZabbixTLS, "none", "unsupported":
		default:
			return false
		}
		seen[x.ID] = true
		if uses += len(x.Uses); uses > MaxLinuxServiceUses || slices.ContainsFunc(x.Uses, func(u LinuxServiceUse) bool { return !u.valid() }) {
			return false
		}
	}
	raw, err := json.Marshal(s)
	return err == nil && len(raw) <= MaxLinuxServicesBytes
}

func reportsLinuxServices(o Operation, result string) bool {
	var v struct {
		Services json.RawMessage `json:"linux_services"`
	}
	return o.Kind == Inventory && json.Unmarshal([]byte(result), &v) == nil && v.Services != nil
}
