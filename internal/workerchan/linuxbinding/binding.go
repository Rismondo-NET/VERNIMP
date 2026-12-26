// Package linuxbinding defines the selectors shared by the console and Linux agent.
package linuxbinding

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	PEM          = "pem_files"
	PFX          = "pkcs12_file"
	PFXUnit      = "pkcs12_unit"
	Nginx        = "nginx"
	Apache       = "apache"
	HAProxy      = "haproxy"
	Generic      = "generic_unit"
	ProbeOption  = "option.probe_protocol"
	SMTPStartTLS = "smtp_starttls"
	// PostgreSQL and FTP also start TLS inside their own protocol.
	PostgreSQLStartTLS = "postgresql_starttls"
	FTPStartTLS        = "ftp_starttls"
	// Zabbix speaks TLS from the first byte and ends the handshake of a caller
	// without a certificate, after it has proved its own.
	ZabbixTLS = "zabbix_tls"
	// OpenClaw delivers a PEM certificate chain and key to the OpenClaw
	// Gateway's TLS listener. The host chooses file watching or restart.
	OpenClaw = "openclaw_gateway"
	// Unchecked activates a service whose certificate no probe can observe,
	// such as a VPN or RADIUS server. A delivery to it is never verified.
	Unchecked = "unchecked_unit"
)

var (
	ErrInvalid = errors.New("invalid Linux binding")
	filePath   = regexp.MustCompile(`^/[a-zA-Z0-9._/-]{1,252}$`)
	unitName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9:_.@-]{0,100}\.service$`)
	secretID   = regexp.MustCompile(`^sec_[a-z0-9]{1,60}$`)
)

func Path(s string) bool { return filePath.MatchString(s) && path.Clean(s) == s }
func Unit(s string) bool { return unitName.MatchString(s) }

// ZabbixUnit reports whether the check for Zabbix fits the unit. The check
// accepts a handshake that the service ends, so it is not offered elsewhere.
func ZabbixUnit(s string) bool {
	switch s {
	case "zabbix-server.service", "zabbix-proxy.service", "zabbix-agent.service", "zabbix-agent2.service":
		return true
	}
	return false
}

type HostScope struct {
	Arch        string   `json:"arch"`
	Paths       []string `json:"paths"`
	Units       []string `json:"units"`
	DirectPaths []string `json:"direct_paths,omitempty"`
	PKCS12Units []string `json:"pkcs12_units,omitempty"`
	// OpenClawUnits lists units the host administrator authorized with the
	// openclaw_gateway profile. Agents without the profile never send it.
	OpenClawUnits []string `json:"openclaw_units,omitempty"`
	// UncheckedUnits lists units with the unchecked_unit profile. An agent
	// without such a grant never sends it.
	UncheckedUnits []string `json:"unchecked_units,omitempty"`
}

func (s HostScope) Valid() bool {
	if (s.Arch != "amd64" && s.Arch != "arm64") || s.Paths == nil || s.Units == nil || len(s.Paths) > 8 || len(s.Units) > 16 ||
		!slices.IsSorted(s.Paths) || !slices.IsSorted(s.Units) {
		return false
	}
	textBytes := 0
	for i, p := range s.Paths {
		if !Path(p) || i > 0 && s.Paths[i-1] == p {
			return false
		}
		textBytes += len(p)
	}
	for i, u := range s.Units {
		if !Unit(u) || i > 0 && s.Units[i-1] == u {
			return false
		}
		textBytes += len(u)
	}
	for _, u := range s.OpenClawUnits {
		// A unit has exactly one local profile.
		if slices.Contains(s.PKCS12Units, u) {
			return false
		}
	}
	for _, u := range s.UncheckedUnits {
		if slices.Contains(s.PKCS12Units, u) || slices.Contains(s.OpenClawUnits, u) {
			return false
		}
	}
	return textBytes <= 750 && sortedSubset(s.DirectPaths, s.Paths) && sortedSubset(s.PKCS12Units, s.Units) &&
		sortedSubset(s.OpenClawUnits, s.Units) && sortedSubset(s.UncheckedUnits, s.Units)
}

func sortedSubset(entries, allowed []string) bool {
	if len(entries) > len(allowed) || !slices.IsSorted(entries) {
		return false
	}
	for i, p := range entries {
		if !slices.Contains(allowed, p) || i > 0 && entries[i-1] == p {
			return false
		}
	}
	return true
}

// ScopeDirectory chooses the closest local rule. A narrower directory's
// direct-only rule overrides a recursive grant at a parent.
func ScopeDirectory(roots []string, name string) string {
	best := ""
	for _, root := range roots {
		if len(root) > len(best) && strings.HasPrefix(name, root+"/") {
			best = root
		}
	}
	return best
}

// CoversDirectory reports whether files directly inside dir are already covered
// by this scope, using the same closest-rule precedence as the agent.
func (s *HostScope) CoversDirectory(dir string) bool {
	if s == nil || !Path(dir) {
		return false
	}
	root := ScopeDirectory(s.Paths, dir+"/x")
	return root != "" && (root == dir || !slices.Contains(s.DirectPaths, root))
}

// AllowsPKCS12Unit requires an explicit grant on the most recent poll.
// File-only agents never advertise PKCS12Units. The agent rechecks its
// own live configuration and filesystem immediately before use.
func (s *HostScope) AllowsPKCS12Unit(params map[string]string) bool {
	if s == nil || !slices.Contains(s.PKCS12Units, params["unit"]) {
		return false
	}
	return s.covers(params["pkcs12_path"])
}

// AllowsOpenClawUnit requires the unit to be locally authorized with the
// openclaw_gateway profile and both output files to lie in the exact local
// path scope the agent reported on its most recent poll.
func (s *HostScope) AllowsOpenClawUnit(params map[string]string) bool {
	if s == nil || !slices.Contains(s.OpenClawUnits, params["unit"]) {
		return false
	}
	return s.covers(params["fullchain_path"]) && s.covers(params["key_path"])
}

// AllowsUncheckedUnit requires the unit to have this profile on the host. The
// administrator accepted there that nothing confirms the new certificate.
func (s *HostScope) AllowsUncheckedUnit(params map[string]string) bool {
	return s != nil && slices.Contains(s.UncheckedUnits, params["unit"]) && s.coversPEM(params)
}

// Allows applies the profile-specific host grant. Profiles without one
// return true and rely on the agent's own unit and path checks.
func (s *HostScope) Allows(kind string, params map[string]string) bool {
	switch kind {
	case Generic:
		if params[ProbeOption] == SMTPStartTLS {
			unit := params["unit"]
			return s != nil && slices.Contains(s.Units, unit) && !slices.Contains(s.PKCS12Units, unit) &&
				!slices.Contains(s.OpenClawUnits, unit) && !slices.Contains(s.UncheckedUnits, unit) && s.covers(params["fullchain_path"]) && s.covers(params["key_path"])
		}
		if p := params[ProbeOption]; p == PostgreSQLStartTLS || p == FTPStartTLS || p == ZabbixTLS {
			return s.AllowsServiceFiles(params)
		}
		return true
	case PFXUnit:
		return s.AllowsPKCS12Unit(params)
	case OpenClaw:
		return s.AllowsOpenClawUnit(params)
	case Unchecked:
		return s.AllowsUncheckedUnit(params)
	default:
		return true
	}
}

// AllowsServiceFiles requires the unit with a PEM profile and every file of
// the binding in the scope the agent reported on its most recent poll.
func (s *HostScope) AllowsServiceFiles(params map[string]string) bool {
	unit := params["unit"]
	if s == nil || !slices.Contains(s.Units, unit) || slices.Contains(s.PKCS12Units, unit) || slices.Contains(s.OpenClawUnits, unit) || slices.Contains(s.UncheckedUnits, unit) {
		return false
	}
	return s.coversPEM(params)
}

func (s *HostScope) coversPEM(params map[string]string) bool {
	for _, role := range pemRoles {
		if name := params[role+"_path"]; name != "" && !s.covers(name) {
			return false
		}
	}
	return true
}

func (s *HostScope) covers(name string) bool {
	root := ScopeDirectory(s.Paths, name)
	return Path(name) && root != "" && (!slices.Contains(s.DirectPaths, root) || path.Dir(name) == root)
}

func Kind(kind string) bool {
	switch kind {
	case PEM, PFX, PFXUnit, Nginx, Apache, HAProxy, Generic, OpenClaw, Unchecked:
		return true
	default:
		return false
	}
}

var pemRoles = []string{"certificate", "fullchain", "combined", "chain", "key"}

func PKCS12(kind string) bool { return kind == PFX || kind == PFXUnit }

func FileOnly(kind string) bool { return kind == PEM || kind == PFX }

// roles lists the output files of a profile. Every role of a profile with
// fixed outputs is required.
func roles(kind string) (roles []string, fixed bool) {
	switch {
	case PKCS12(kind):
		return []string{"pkcs12"}, false
	case kind == OpenClaw:
		return []string{"fullchain", "key"}, true
	default:
		return pemRoles, false
	}
}

type File struct {
	Role string
	Path string
	UID  int
	GID  int
	Mode uint32
}

func (f File) Private() bool { return f.Role == "key" || f.Role == "combined" || f.Role == "pkcs12" }

type Selection struct {
	Files       []File // the first file represents the configured leaf on read-back
	Unit        string
	PasswordRef string
}

func Fields(kind string) []string {
	var fields []string
	outputs, _ := roles(kind)
	if !FileOnly(kind) {
		fields = append(fields, "unit")
	}
	if PKCS12(kind) {
		fields = append(fields, "password_secret_id")
	}
	for _, role := range outputs {
		for _, suffix := range []string{"path", "uid", "gid", "mode"} {
			fields = append(fields, role+"_"+suffix)
		}
	}
	return fields
}

func Parse(kind string, params map[string]string) (Selection, error) {
	var s Selection
	if !Kind(kind) {
		return s, ErrInvalid
	}
	known := make(map[string]bool)
	for _, field := range Fields(kind) {
		known[field] = true
	}
	for field := range params {
		if !known[field] {
			return s, ErrInvalid
		}
	}
	outputs, fixed := roles(kind)
	if PKCS12(kind) {
		s.PasswordRef = params["password_secret_id"]
		if !secretID.MatchString(s.PasswordRef) {
			return s, ErrInvalid
		}
	}
	if !FileOnly(kind) {
		s.Unit = params["unit"]
		if !Unit(s.Unit) {
			return s, ErrInvalid
		}
	}
	seen := map[string]bool{}
	hasLeaf := false
	for _, role := range outputs {
		f := File{Role: role, Path: params[role+"_path"], Mode: 0644}
		if f.Private() {
			f.Mode = 0600
		}
		uid, gid, mode := params[role+"_uid"], params[role+"_gid"], params[role+"_mode"]
		if f.Path == "" {
			if fixed {
				return s, ErrInvalid
			}
			if uid != "" || gid != "" || mode != "" {
				return s, ErrInvalid
			}
			continue
		}
		if !Path(f.Path) || seen[f.Path] || !allowedExtension(path.Ext(f.Path), role) {
			return s, ErrInvalid
		}
		seen[f.Path] = true
		var err error
		if f.UID, err = fileID(uid); err != nil {
			return s, ErrInvalid
		}
		if f.GID, err = fileID(gid); err != nil {
			return s, ErrInvalid
		}
		if mode != "" {
			m, err := strconv.ParseUint(mode, 8, 9)
			if err != nil || len(mode) != 4 || mode[0] != '0' || m&0600 != 0600 || m&^0644 != 0 || f.Private() && m&0004 != 0 {
				return s, ErrInvalid
			}
			f.Mode = uint32(m)
		}
		hasLeaf = hasLeaf || role == "certificate" || role == "fullchain" || role == "combined" || role == "pkcs12"
		s.Files = append(s.Files, f)
	}
	if !hasLeaf {
		return s, ErrInvalid
	}
	return s, nil
}

func fileID(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 31)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, ErrInvalid
	}
	return int(n), nil
}

func allowedExtension(ext, role string) bool {
	ext = strings.ToLower(ext)
	if role == "pkcs12" {
		return ext == ".p12" || ext == ".pfx"
	}
	switch ext {
	case ".pem", ".crt", ".cer", ".cert", ".key":
		return true
	default:
		return false
	}
}
