package workerchan

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const (
	Version       = "1"
	LeaseDuration = 2 * time.Minute
	MaxArtifact   = 2 << 20
	MaxReport     = 128 << 10
	Inventory     = "inventory"
	ImportPFX     = "import_pfx"
	Bind          = "bind"
	ReadBinding   = "read_binding"
	RemoveOld     = "remove_old"
	// PreflightBinding and InitializeBinding are the first setup of one
	// service binding: see binding_initialization.go.
	PreflightBinding  = "preflight_binding"
	InitializeBinding = "initialize_binding"
)

var hexFingerprint = regexp.MustCompile(`^[a-f0-9]{64}$`)
var siteName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)
var applicationID = regexp.MustCompile(`^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$`)
var sqlInstance = regexp.MustCompile(`^[A-Za-z_#][A-Za-z0-9_#$]{0,15}$`)
var reportServer = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
var versionName = regexp.MustCompile(`^[A-Za-z0-9.+-]{1,32}$`)

const (
	LDAPSBinding      = "ldaps"
	WinRMHTTPSBinding = "winrm_https"
	SSTPBinding       = "sstp"
	RDSRoleBinding    = "rds_role"
	// HTTPSysAppBinding is another application's own HTTP.sys certificate
	// entry: address (an IP, or a DNS name for an SNI entry), port and app_id.
	HTTPSysAppBinding = "http_sys_app"
	IISSSLModeOption  = "option.iis_ssl_mode"
	IISSSLModeAuto    = "Auto"
	IISSSLModeIP      = "IP:port"
	IISSSLModeSNI     = "SNI"
	SSTPOwnerOption   = "option.sstp_owner"
	SSTPOwnerOnly     = "SSTP only"
	SSTPOwnerShared   = "IIS wildcard"
	// WindowsStoreBinding is the LocalMachine\My store itself. It is a place
	// in the console, never a worker selection: Validate refuses it, so no
	// operation carries it to a host. import_pfx delivers it and an inventory
	// that names the leaf without selectors reads it back.
	WindowsStoreBinding = "windows_store"
)

// StorePlace reports whether a paired kind is a certificate store place that
// no worker operation names as a binding.
func StorePlace(kind string) bool { return kind == WindowsStoreBinding }

func fingerprint(s string) bool         { return hexFingerprint.MatchString(s) }
func optionalFingerprint(s string) bool { return s == "" || fingerprint(s) }

type Binding struct {
	Kind   string            `json:"kind"`
	Params map[string]string `json:"params"`
}

func (b Binding) Validate() error {
	if b.Params == nil {
		return ErrInvalid
	}
	switch b.Kind {
	case "rdgw", "rdp_listener":
		if len(b.Params) == 0 {
			return nil
		}
	case LDAPSBinding:
		host := b.Params["dc_fqdn"]
		if len(b.Params) == 1 && strings.Contains(host, ".") && internalca.ValidDNSName(host) {
			return nil
		}
	case WinRMHTTPSBinding:
		address := b.Params["address"]
		ip, namedIP := strings.CutPrefix(address, "IP:")
		if len(b.Params) == 1 && (address == "*" || (namedIP && canonicalBindingIP(ip))) {
			return nil
		}
	case SSTPBinding:
		owner := b.Params[SSTPOwnerOption]
		if len(b.Params) == 0 || (len(b.Params) == 1 && (owner == SSTPOwnerOnly || owner == SSTPOwnerShared)) {
			return nil
		}
	case FederationBinding:
		if FederationNodes(b.Params) != nil {
			return nil
		}
	case ManagementServiceBinding, FederationProxyBinding:
		if len(b.Params) == 0 {
			return nil
		}
	case RDSRoleBinding:
		if len(b.Params) == 1 {
			switch b.Params["role"] {
			case "RDWebAccess", "RDRedirector", "RDPublishing":
				return nil
			}
		}
	case SQLServerBinding:
		if len(b.Params) == 1 && sqlInstance.MatchString(b.Params["instance"]) {
			return nil
		}
	case ReportingServicesBinding:
		if len(b.Params) == 1 && reportServer.MatchString(b.Params["instance"]) {
			return nil
		}
	case NPSBinding:
		if len(b.Params) == 1 && policyName(b.Params[NPSPolicyParam]) {
			return nil
		}
	case ExchangeBinding:
		if len(b.Params) == 0 || len(b.Params) == 1 && fingerprint(b.Params[ExchangeReplacesOption]) {
			return nil
		}
	case HTTPSysAppBinding:
		address := b.Params["address"]
		if len(b.Params) == 3 && canonicalPort(b.Params["port"]) && applicationID.MatchString(b.Params["app_id"]) &&
			(canonicalBindingIP(address) || (strings.Trim(address, "0123456789.") != "" && internalca.ValidDNSName(address))) {
			return nil
		}
	case "iis":
		h, present := b.Params["hostname"]
		if !present || (h != "" && !internalca.ValidDNSName(h)) || !siteName.MatchString(b.Params["site"]) {
			return ErrInvalid
		}
		mode, hasMode := b.Params[IISSSLModeOption]
		if (!hasMode && len(b.Params) != 4) || (hasMode && (len(b.Params) != 5 ||
			(mode != IISSSLModeAuto && mode != IISSSLModeIP && (mode != IISSSLModeSNI || h == "")))) {
			return ErrInvalid
		}
		ip := b.Params["ip"]
		if ip != "*" && !canonicalBindingIP(ip) {
			return ErrInvalid
		}
		if canonicalPort(b.Params["port"]) {
			return nil
		}
	}
	if linuxbinding.Kind(b.Kind) {
		_, err := linuxbinding.Parse(b.Kind, b.Params)
		if err == nil {
			return nil
		}
	}
	return ErrInvalid
}

func canonicalPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == p
}

func canonicalBindingIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Zone() == "" && a.Unmap().String() == ip
}

// Operation is the stored typed metadata. Transport-only secrets are never
// fields of this type and are not stored in the operation journal.
type Operation struct {
	Kind        string               `json:"kind"`
	Fingerprint string               `json:"fingerprint,omitempty"`
	Binding     *Binding             `json:"binding,omitempty"`
	Bindings    []Binding            `json:"bindings,omitempty"`
	Previous    *string              `json:"previous,omitempty"`
	Current     string               `json:"current,omitempty"`
	AgentUpdate *AgentUpdateTarget   `json:"agent_update,omitempty"`
	Enrollment  *EnrollmentOperation `json:"enrollment,omitempty"`
	DNS         *DNSRecord           `json:"dns,omitempty"`
	Root        *RootTrust           `json:"root,omitempty"`
	Request     *KeyRequest          `json:"request,omitempty"`
	// LocalKey: the key of this import_pfx is on the computer already.
	LocalKey bool `json:"local_key,omitempty"`
	// Initialize is the explicit choice of an initialize_binding operation:
	// InitializeAdoptServed or InitializeFirstActivation. Every other kind
	// leaves it empty, so their stored JSON is unchanged.
	Initialize string `json:"initialize,omitempty"`
}

func (o Operation) Validate() error {
	if o.Initialize != "" && o.Kind != InitializeBinding {
		return ErrInvalid
	}
	if o.Request != nil || o.Kind == CreateRequest {
		if o.keyRequestValid() {
			return nil
		}
		return ErrInvalid
	}
	if o.LocalKey && o.Kind != ImportPFX {
		return ErrInvalid
	}
	if o.Root != nil || o.Kind == TrustRoot || o.Kind == ReadRoot {
		if o.Root != nil && o.Root.valid(o.Kind) && o.Enrollment == nil && o.AgentUpdate == nil && o.DNS == nil && o.Binding == nil &&
			len(o.Bindings) == 0 && o.Fingerprint == "" && o.Previous == nil && o.Current == "" {
			return nil
		}
		return ErrInvalid
	}
	if o.Enrollment != nil || o.Kind == SubmitCSR || o.Kind == RetrieveRequest {
		if o.AgentUpdate == nil && o.DNS == nil && o.enrollmentValid() {
			return nil
		}
		return ErrInvalid
	}
	if o.AgentUpdate != nil {
		return ErrInvalid // software operations use a separate authorization path
	}
	if o.Kind == DNSChallenge {
		if o.DNS != nil && o.DNS.valid() && o.Binding == nil && len(o.Bindings) == 0 &&
			o.Fingerprint == "" && o.Previous == nil && o.Current == "" {
			return nil
		}
		return ErrInvalid
	}
	if o.DNS != nil {
		return ErrInvalid
	}
	if o.Binding != nil && o.Binding.Validate() != nil {
		return ErrInvalid
	}
	if !optionalFingerprint(o.Fingerprint) || !optionalFingerprint(o.Current) || (o.Previous != nil && !optionalFingerprint(*o.Previous)) {
		return ErrInvalid
	}
	if len(o.Bindings) > 32 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, b := range o.Bindings {
		if b.Validate() != nil {
			return ErrInvalid
		}
		k := bindingKey(b)
		if b.Kind == SSTPBinding || b.Kind == LDAPSBinding || b.Kind == FederationBinding {
			k = b.Kind // There is one local service, regardless of the ownership choice, DNS name or farm.
		}
		if seen[k] {
			return ErrInvalid
		}
		seen[k] = true
	}
	switch o.Kind {
	case ADCSDirectory:
		if o.Binding == nil && len(o.Bindings) == 0 && o.Fingerprint == "" && o.Previous == nil && o.Current == "" {
			return nil
		}
	case Inventory:
		if o.Binding == nil && o.Previous == nil && o.Current == "" {
			return nil
		}
	case ImportPFX:
		if o.Binding == nil && len(o.Bindings) == 0 && o.Fingerprint != "" && o.Previous == nil && o.Current == "" {
			return nil
		}
	case Bind:
		if o.Binding != nil && len(o.Bindings) == 0 && o.Previous != nil && (o.Fingerprint != "" || *o.Previous != "") && o.Current == "" {
			return nil
		}
	case ReadBinding:
		// For an AD FS farm, a fingerprint also asks whether every other server
		// has that certificate.
		if o.Binding != nil && len(o.Bindings) == 0 && (o.Fingerprint == "" || o.Binding.Kind == FederationBinding) && o.Previous == nil && o.Current == "" {
			return nil
		}
	case PreflightBinding:
		if o.Binding != nil && o.Binding.Kind == LDAPSBinding && len(o.Bindings) == 0 && o.Previous == nil && o.Current == "" {
			return nil
		}
	case InitializeBinding:
		if o.Binding != nil && o.Binding.Kind == LDAPSBinding && len(o.Bindings) == 0 && o.Previous != nil && fingerprint(o.Fingerprint) &&
			o.Current == "" && validInitialization(o.Initialize, o.Fingerprint, *o.Previous) {
			return nil
		}
	case RemoveOld:
		if o.Binding != nil && len(o.Bindings) == 0 && o.Previous != nil && o.Fingerprint != "" && o.Current != "" && o.Fingerprint != o.Current && o.Fingerprint != *o.Previous {
			return nil
		}
	}
	return ErrInvalid
}

func bindingKey(b Binding) string {
	if b.Kind == "iis" && b.Params[IISSSLModeOption] == IISSSLModeAuto {
		b = b.withoutIISMode()
	}
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	raw, _ := json.Marshal(b)
	return string(raw)
}

type Installed struct {
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"not_after"`
	Paths       []string  `json:"paths,omitempty"`
	// Details is display text from an explicit inspection only.
	Details *CertificateDetails `json:"details,omitempty"`
}

type Selection struct {
	Binding     Binding `json:"binding"`
	Fingerprint string  `json:"fingerprint"`
	Shared      bool    `json:"shared,omitempty"`
	// Held is why the agent could not read this place, see HeldBindingsFeature.
	Held *FailureReason `json:"held,omitempty"`
}

type InventoryResult struct {
	Certificates []Installed `json:"certificates"`
	Bindings     []Selection `json:"bindings"`
	Discovery    *Discovery  `json:"discovery,omitempty"`
	// LinuxServices needs LinuxServicesFeature in the same lease.
	LinuxServices *LinuxServices `json:"linux_services,omitempty"`
}

// Discovery is a partial, read-only snapshot. Places are display labels only,
// never selectors for binding, cleanup, network requests or authorization.
type Discovery struct {
	Coverage map[string]string `json:"coverage"`
	Uses     []CertificateUse  `json:"uses"`
	// Services is the Windows service catalogue. Nil: not reported.
	Services []ServiceCertificates `json:"services,omitzero"`
}

type CertificateUse struct {
	Provider    string `json:"provider"`
	Place       string `json:"place"`
	Fingerprint string `json:"fingerprint"`
	Shared      bool   `json:"shared,omitempty"`
}

// windowsCoverage are the providers every Windows inventory reports a status
// for. Each is also an accepted coverage key, so a key added here is accepted
// without a second edit.
var windowsCoverage = []string{"personal_store", "iis", "http_sys", "rdgw", "rdp_listener", "winrm_https", "ldaps", "sstp", "rds_role"}

// extraCoverage are the other accepted coverage keys: extensions of a Windows
// inventory and the standalone JVM inventory of Linux. None of them is required.
var extraCoverage = []string{"adfs", "exchange", "tomcat"}

var discoveryLabel = regexp.MustCompile(`^[a-zA-Z0-9 ._:\[\]*()-]{1,320}$`)

func (d *Discovery) valid(o Operation) bool {
	if d == nil {
		return true // Legacy windows workers and other platforms.
	}
	if o.Fingerprint != "" || len(o.Bindings) != 0 || d.Uses == nil || len(d.Uses) > 160 {
		return false
	}
	// Linux can send a standalone, locally collected JVM inventory. Windows
	// payloads must retain the complete original coverage, even when extended.
	if len(d.Coverage) != 1 || d.Coverage["tomcat"] == "" {
		for _, k := range windowsCoverage {
			if d.Coverage[k] == "" {
				return false
			}
		}
	}
	for provider, status := range d.Coverage {
		if !slices.Contains(windowsCoverage, provider) && !slices.Contains(extraCoverage, provider) {
			return false
		}
		switch status {
		case "read", "partial", "truncated", "unsupported", "unavailable", "absent":
		default:
			return false
		}
	}
	tomcat := 0
	for _, u := range d.Uses {
		if u.Provider == "personal_store" || !discoveryLabel.MatchString(u.Place) || strings.TrimSpace(u.Place) == "" || !optionalFingerprint(u.Fingerprint) {
			return false
		}
		if u.Provider == "tomcat" {
			tomcat++
			if tomcat > 64 || !strings.HasPrefix(u.Place, "Tomcat ") || u.Shared {
				return false
			}
		}
		switch d.Coverage[u.Provider] {
		case "read", "partial", "truncated":
		default:
			return false
		}
	}
	return true
}

type ReadResult struct {
	Fingerprint *string `json:"fingerprint"`
	Shared      bool    `json:"shared,omitempty"`
}

type Report struct {
	ID     string          `json:"id"`
	Lease  string          `json:"lease"`
	Status string          `json:"status"`
	Result json.RawMessage `json:"result"`
}

// FailureReason is what a failed report may say once the server advertises the
// failure-reason feature. Every field is optional: a report without them is the
// empty object it always was. None of it is free text.
type FailureReason struct {
	Reason string `json:"reason,omitempty"`
	// Detail is what the host's log line carries for the reason, if anything.
	Detail string   `json:"detail,omitempty"`
	Also   []string `json:"also,omitempty"`
	// Held: the host refuses further IIS writes to this binding's address and
	// port until its administrator releases the hold on the host.
	Held bool `json:"held,omitempty"`
}

func (f FailureReason) valid(o Operation) bool {
	if f.Reason == "" {
		return f.Detail == "" && len(f.Also) == 0 && !f.Held
	}
	if len(f.Also) > 3 {
		return false
	}
	return !f.Held || (o.Kind == Bind && o.Binding.Kind == "iis")
}

func resultFor(o Operation, r Report) (string, error) {
	return resultForLease(o, r, false)
}

// resultForLease decodes a report strictly. details permits only the display
// fields offered for this operation (inspection inventory or LDAPS preflight).
func resultForLease(o Operation, r Report, details bool) (string, error) {
	var into any
	if r.Status == "failed" {
		into = &FailureReason{}
	} else if r.Status != "ok" {
		return "", ErrInvalid
	} else {
		switch o.Kind {
		case Inventory:
			into = &InventoryResult{}
		case ReadBinding:
			into = &ReadResult{}
		case PreflightBinding:
			// Stored reports also pass here, outside the HTTP decoder. Keep
			// duplicate or case-variant keys from changing the observations.
			if !ValidReportJSON(r.Result) {
				return "", ErrInvalid
			}
			into = &PreflightResult{}
		case SubmitCSR, RetrieveRequest:
			into = &EnrollmentResult{}
		case TrustRoot, ReadRoot:
			if !ValidReportJSON(r.Result) {
				return "", ErrInvalid
			}
			into = &RootResult{}
		case ADCSDirectory:
			if !ValidReportJSON(r.Result) {
				return "", ErrInvalid
			}
			into = &DirectoryResult{}
		case CreateRequest:
			into = &RequestResult{}
		default:
			into = &struct{}{}
		}
	}
	if raw := bytes.TrimSpace(r.Result); len(raw) == 0 || raw[0] != '{' {
		return "", ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(r.Result))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil || d.Decode(new(any)) != io.EOF {
		return "", ErrInvalid
	}
	switch v := into.(type) {
	case *FailureReason:
		if !v.valid(o) {
			return "", ErrInvalid
		}
		*v = v.normalized()
	case *InventoryResult:
		if v.Certificates == nil || v.Bindings == nil || len(v.Certificates) > 256 || len(v.Bindings) != len(o.Bindings) || !v.Discovery.valid(o) || !v.Discovery.validServices(details) ||
			!validCertificateDetails(v.Certificates, details) || !v.LinuxServices.valid(details) {
			return "", ErrInvalid
		}
		want := map[string]bool{}
		for _, b := range o.Bindings {
			want[bindingKey(b)] = true
		}
		selected := map[string]bool{}
		for _, b := range v.Bindings {
			k := bindingKey(b.Binding)
			if !want[k] || !optionalFingerprint(b.Fingerprint) || (b.Shared && b.Binding.Kind != "iis") || !b.validHeld() {
				return "", ErrInvalid
			}
			if b.Held != nil {
				*b.Held = b.Held.normalized()
			}
			delete(want, k)
			selected[b.Fingerprint] = true
		}
		seen := map[string]bool{}
		for _, x := range v.Certificates {
			if !fingerprint(x.Fingerprint) || seen[x.Fingerprint] || x.NotAfter.IsZero() || x.NotAfter.Year() < 1900 || x.NotAfter.Year() > 9999 ||
				(o.Fingerprint != "" && x.Fingerprint != o.Fingerprint && !selected[x.Fingerprint]) {
				return "", ErrInvalid
			}
			if len(x.Paths) > 4 {
				return "", ErrInvalid
			}
			for _, path := range x.Paths {
				if !linuxbinding.Path(path) {
					return "", ErrInvalid
				}
			}
			seen[x.Fingerprint] = true
		}
	case *EnrollmentResult:
		if !v.valid(*o.Enrollment) {
			return "", ErrInvalid
		}
	case *RequestResult:
		if len(v.CSR) == 0 || len(v.CSR) > maxKeyRequest {
			return "", ErrInvalid
		}
	case *PreflightResult:
		if (!details && v.ServedNames != nil) || !v.valid(o) {
			return "", ErrInvalid
		}
	case *RootResult:
		if !v.valid(o) {
			return "", ErrInvalid
		}
	case *DirectoryResult:
		if !v.valid() {
			return "", ErrInvalid
		}
	case *ReadResult:
		if v.Fingerprint == nil || !optionalFingerprint(*v.Fingerprint) || (v.Shared && o.Binding.Kind != "iis") {
			return "", ErrInvalid
		}
	}
	b, err := json.Marshal(into)
	return string(b), err
}
