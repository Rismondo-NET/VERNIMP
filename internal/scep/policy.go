package scep

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

// The protocols a profile can speak. A stored policy without one is a SCEP profile.
const (
	ProtocolSCEP = "scep"
	ProtocolEST  = "est"
)

// How a first request is authorized. A profile uses exactly one method. EST
// knows only AuthOneTime, whose challenge is the enrollment secret there.
const (
	AuthStatic  = "static"
	AuthOneTime = "one_time"
	AuthManual  = "manual"
	AuthIntune  = "intune"
)

// Profile is the policy behind one enrollment URL.
type Profile struct {
	Revision    string `json:"revision"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	CAID        string `json:"caId"`
	Environment string `json:"environment"`
	Enabled     bool   `json:"enabled"`
	Settings
	// The rest is derived for the reader and never stored in the policy.
	Issuer        string `json:"issuer"` // vernimp, acme or adcs
	URL           string `json:"url,omitempty"`
	HTTPURL       string `json:"httpUrl,omitempty"`
	Fingerprint   string `json:"caFingerprint,omitempty"`
	FingerprintOf string `json:"caFingerprintOf,omitempty"`
	// Thumbprint is the SHA-1 digest of the issuing CA, as Windows shows it.
	Thumbprint   string     `json:"caThumbprint,omitempty"`
	RAExpiresAt  *time.Time `json:"raExpiresAt,omitempty"`
	ChallengeSet bool       `json:"challengeSet"`
	Pending      int        `json:"pending"`
	Status       string     `json:"status"`
	// RegistrationCertificate describes the certificate of RegistrationCertificateID.
	RegistrationCertificate *RegistrationCertificate `json:"registrationCertificate,omitempty"`
	// IntuneCertificate is only filled for a single profile.
	IntuneCertificate *IntuneCertificate `json:"intuneCertificate,omitempty"`
	// Stopped is only filled for a single profile that sends nothing to the CA,
	// because the CA issued what the profile does not allow.
	Stopped *Stop `json:"stopped,omitempty"`
	// DeviceEnrollment is set for a connected profile without a list of IDs.
	DeviceEnrollment *DeviceEnrollment `json:"deviceEnrollment,omitempty"`
	// WithoutLabel says that the profile answers at the address without a
	// label as well. WithoutLabelURL is that address, where it can be offered.
	WithoutLabel    bool   `json:"withoutLabel"`
	WithoutLabelURL string `json:"withoutLabelUrl,omitempty"`
	GrantView
	intuneEnd, stopped, changed int64
	withoutLabelNow             string       // see WithoutLabelNow
	proven                      *deviceProof // of a device identity profile
}

// Settings are the parts of a profile an administrator edits.
type Settings struct {
	Protocol string `json:"protocol"`
	// Kind is empty, or KindDeviceIdentity. It is chosen when the profile is
	// created and left out when empty, so that the settings of every other
	// profile stay as they were stored.
	Kind string `json:"kind,omitempty"`
	// WithoutList lets every device enroll that the Intune profile of a device
	// identity profile is assigned to. Without it only the listed IDs may. It is
	// a setting of its own, so that an empty list never means everybody.
	WithoutList bool `json:"withoutList,omitempty"`
	// Template is the AD CS template the certificates come from.
	Template string `json:"template,omitempty"`
	// RegistrationCertificateID names the certificate of the AD CS CA that
	// answers SCEP devices. Without one the registration authority signs itself.
	RegistrationCertificateID string `json:"registrationCertificateId,omitempty"`

	DNSProfileIDs []string `json:"dnsProfileIds,omitempty"`
	Authorization string   `json:"authorization"`
	Names         Names    `json:"names"`
	KeyTypes      []string `json:"keyTypes"`
	KeyUsages     []string `json:"keyUsages"`
	ExtendedUsage []string `json:"extendedKeyUsages"`
	ValidityDays  int      `json:"validityDays"`
	AllowRenewal  bool     `json:"allowRenewal"`
	RenewalDays   int      `json:"renewalDays"`
	MaxPerHour    int      `json:"maxPerHour"`
	AllowHTTP     bool     `json:"allowHttp"`
	// Allow3DES also opens requests that are encrypted with triple DES. The
	// certificate in the reply is always encrypted with AES. It is left out when off, so that a review of the settings
	// from an earlier version stays valid.
	Allow3DES bool    `json:"allow3des,omitempty"`
	Intune    *Intune `json:"intune,omitempty"`
}

// Names lists what a request may ask for. A kind with an empty list is refused.
type Names struct {
	// CommonNames apply to a common name that is not also a requested
	// alternative name, and to every one if Intune manages the common names. An
	// asterisk stands for any text.
	CommonNames []string `json:"commonNames"`
	// DNS holds exact names, or *.example.test for every name one level below.
	DNS []string `json:"dns"`
	// IPRanges are addresses or CIDR ranges.
	IPRanges []string `json:"ipRanges"`
	// EmailDomains and UPNSuffixes are the part after the at sign.
	EmailDomains []string `json:"emailDomains"`
	UPNSuffixes  []string `json:"upnSuffixes"`
	// URIPrefixes match the start of a URI. A prefix ends at a whole host name or
	// path segment.
	URIPrefixes []string `json:"uriPrefixes"`
	// Subject lists the values allowed for further subject fields.
	Subject map[string][]string `json:"subject"`
	// Intune holds the kinds of names that Intune manages, see managedKinds. It is
	// left out when empty, so that a review of settings from before stays valid.
	Intune []string `json:"intune,omitempty"`
}

// Intune identifies the app registration that validates challenges. A profile
// without one is not connected to Intune yet and takes no enrollment.
type Intune struct {
	TenantID string `json:"tenantId"`
	ClientID string `json:"clientId"`
}

var (
	keyTypes      = []string{"rsa-2048", "rsa-3072", "rsa-4096"}
	curveTypes    = []string{string(pki.ECDSAP256), string(pki.ECDSAP384)}
	subjectFields = []string{"O", "OU", "C", "ST", "L", "SERIALNUMBER", fieldEmail, "UID", fieldDomain, fieldUnstructured, "UNSTRUCTUREDADDRESS"}
	uuid          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Label names the protocol in texts for people.
func (s Settings) Label() string { return strings.ToUpper(s.Protocol) }

func (i *Intune) normalize() {
	i.TenantID = strings.ToLower(strings.TrimSpace(i.TenantID))
	i.ClientID = strings.ToLower(strings.TrimSpace(i.ClientID))
}

func (i Intune) validate() error {
	if !uuid.MatchString(i.TenantID) || !uuid.MatchString(i.ClientID) {
		return errors.New("enter both the directory (tenant) ID and the application (client) ID of the Entra app registration")
	}
	return nil
}

// sameTenant says whether both settings ask the same Entra tenant.
func (s Settings) sameTenant(other Settings) bool {
	return s.Intune != nil && other.Intune != nil && s.Intune.TenantID == other.Intune.TenantID
}

// unconnected says that devices cannot enroll before the app registration is known.
func (s Settings) unconnected() bool { return s.Authorization == AuthIntune && s.Intune == nil }

// deviceKeys are the key types the protocol can certify. SCEP encrypts its
// reply to the device key, which only RSA can do.
func (s Settings) deviceKeys() []string {
	if s.Protocol == ProtocolEST {
		return slices.Concat(keyTypes, curveTypes)
	}
	return keyTypes
}

func (s *Settings) normalize() {
	trim := func(list []string, lower bool) []string {
		out := []string{}
		for _, v := range list {
			if v = strings.TrimSpace(v); lower {
				v = strings.ToLower(v)
			}
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	n := &s.Names
	n.CommonNames, n.DNS, n.IPRanges = trim(n.CommonNames, false), trim(n.DNS, true), trim(n.IPRanges, true)
	n.URIPrefixes = trim(n.URIPrefixes, false)
	for _, list := range []*[]string{&n.EmailDomains, &n.UPNSuffixes} {
		*list = trim(*list, true)
		for i, v := range *list {
			(*list)[i] = strings.TrimPrefix(v, "@")
		}
	}
	subject := map[string][]string{}
	for field, values := range n.Subject {
		if values = trim(values, false); len(values) != 0 {
			subject[strings.ToUpper(field)] = values
		}
	}
	n.Subject = subject
	// In one order, so that the same choice is always the same setting.
	kinds := trim(n.Intune, true)
	slices.SortFunc(kinds, func(a, b string) int { return slices.Index(managedKinds, a) - slices.Index(managedKinds, b) })
	if n.Intune = nil; len(kinds) != 0 {
		n.Intune = kinds
	}
	if s.Intune != nil {
		s.Intune.normalize()
	}
	if s.Authorization != AuthIntune || s.Intune != nil && *s.Intune == (Intune{}) {
		s.Intune = nil
	}
	if s.Protocol == "" {
		s.Protocol = ProtocolSCEP
	}
	if s.Protocol == ProtocolEST && s.Authorization == "" {
		s.Authorization = AuthOneTime
	}
	if len(s.KeyTypes) == 0 {
		s.KeyTypes = slices.Clone(s.deviceKeys())
	}
	if len(s.KeyUsages) == 0 {
		s.KeyUsages = []string{"digital_signature", "key_encipherment"}
	}
	if s.MaxPerHour == 0 {
		s.MaxPerHour = 60
	}
	if s.RenewalDays == 0 {
		s.RenewalDays = max(1, s.ValidityDays/5)
	}
	if s.DNSProfileIDs = trim(s.DNSProfileIDs, false); len(s.DNSProfileIDs) == 0 {
		s.DNSProfileIDs = nil
	}
}

// publicOnly are the endings of names no public CA can validate.
var publicOnly = []string{".local", ".localhost", ".internal", ".intranet", ".private", ".corp", ".home", ".lan", ".home.arpa"}

// restrictToPublic refuses what a public CA would not issue, so that a device
// learns it from the administrator and not from a failed order. The CA alone
// decides about key usages and validity.
func (s *Settings) restrictToPublic(internalNames bool, zones []string) error {
	n := s.Names
	switch {
	case s.Authorization == AuthStatic:
		return errors.New("a device sends its challenge inside the certificate request, which goes to the public CA. Use one-time challenges, Intune or manual approval instead of a shared challenge")
	case len(n.Intune) != 0:
		return errors.New("a public CA checks every DNS name itself, so Intune cannot manage names here. Remove names.intune and list the DNS names, or choose a VERNIMP CA")
	case len(n.CommonNames)+len(n.IPRanges)+len(n.EmailDomains)+len(n.UPNSuffixes)+len(n.URIPrefixes) != 0:
		return errors.New("a public CA only issues DNS names here. Remove common names, IP addresses, email addresses, user names and URIs, or choose a VERNIMP CA")
	case len(n.DNS) == 0:
		return errors.New("allow at least one DNS name")
	case s.ValidityDays != 0:
		return errors.New("the public CA sets the validity. Leave validityDays empty")
	case len(s.KeyUsages) != 0:
		return errors.New("the public CA sets the key usages. Leave keyUsages empty")
	case slices.ContainsFunc(s.ExtendedUsage, func(u string) bool { return u != "server_auth" }):
		return errors.New("public CAs issue server certificates, not certificates for client authentication. Choose server_auth only, or a VERNIMP CA")
	}
	for _, name := range n.DNS {
		base := strings.TrimPrefix(name, "*.")
		if !internalNames && (!strings.Contains(base, ".") || slices.ContainsFunc(publicOnly, func(end string) bool { return strings.HasSuffix("."+base, end) })) {
			return fmt.Errorf("%q is an internal name. Public CAs only issue names in the public DNS. Choose a VERNIMP CA", name)
		}
		if dnsplan.ZoneOf(base, zones) == "" {
			return fmt.Errorf("%q is not in a zone of the chosen DNS profiles", name)
		}
	}
	return nil
}

func (s Settings) validate() error {
	switch {
	case s.Protocol != ProtocolSCEP && s.Protocol != ProtocolEST:
		return errors.New("protocol must be scep or est")
	case s.Protocol == ProtocolEST && s.Authorization != AuthOneTime:
		return errors.New("an EST profile authorizes new devices with enrollment secrets. Set authorization to one_time")
	case s.Protocol == ProtocolEST && s.AllowHTTP:
		return errors.New("EST only works over HTTPS. Turn allowHttp off")
	case s.Protocol == ProtocolEST && s.Allow3DES:
		return errors.New("EST encrypts nothing with 3DES. Turn allow3des off")
	}
	switch s.Authorization {
	case AuthStatic, AuthOneTime, AuthManual:
	case AuthIntune:
		if s.Intune != nil {
			if err := s.Intune.validate(); err != nil {
				return fmt.Errorf("%w, or leave both empty", err)
			}
		}
	default:
		return errors.New("authorization must be static, one_time, manual or intune")
	}
	if slices.ContainsFunc(s.KeyTypes, func(k string) bool { return !slices.Contains(s.deviceKeys(), k) }) {
		if s.Protocol == ProtocolEST {
			return errors.New("keyTypes may contain " + strings.Join(s.deviceKeys(), ", "))
		}
		return errors.New("keyTypes may contain rsa-2048, rsa-3072 and rsa-4096. SCEP replies can only be encrypted to RSA keys")
	}
	if !slices.Contains(s.KeyUsages, "digital_signature") ||
		slices.ContainsFunc(s.KeyUsages, func(u string) bool { return u != "digital_signature" && u != "key_encipherment" }) {
		return errors.New("keyUsages must contain digital_signature and may contain key_encipherment")
	}
	if len(s.ExtendedUsage) == 0 || slices.ContainsFunc(s.ExtendedUsage, func(u string) bool { return u != "server_auth" && u != "client_auth" }) {
		return errors.New("choose server_auth, client_auth or both as extendedKeyUsages")
	}
	if s.ValidityDays < 1 || s.ValidityDays > 1825 {
		return errors.New("validityDays must be between 1 and 1825")
	}
	if s.RenewalDays < 1 || s.RenewalDays > s.ValidityDays {
		return errors.New("renewalDays must be between 1 and the validity")
	}
	if s.MaxPerHour < 1 || s.MaxPerHour > 10000 {
		return errors.New("maxPerHour must be between 1 and 10000")
	}
	if err := s.checkManaged(); err != nil {
		return err
	}
	if err := s.checkKind(); err != nil {
		return err
	}
	if s.WithoutList { // it has no names, see checkKind
		return nil
	}
	return s.Names.validate()
}

func (n Names) validate() error {
	lists := [][]string{n.CommonNames, n.DNS, n.IPRanges, n.EmailDomains, n.UPNSuffixes, n.URIPrefixes}
	any := slices.Contains(n.Intune, managedCommonName)
	for _, l := range lists {
		any = any || len(l) != 0
		if len(l) > 200 || slices.ContainsFunc(l, func(v string) bool { return !cleanText(v, 512) }) {
			return errors.New("each list of allowed names holds up to 200 values without control characters")
		}
	}
	if !any {
		return errors.New("allow at least one kind of name")
	}
	for _, name := range n.DNS {
		if !namepolicy.ValidDNSName(strings.TrimPrefix(name, "*.")) {
			return fmt.Errorf("%q is not a DNS name or *.domain pattern", name)
		}
	}
	for _, r := range n.IPRanges {
		if _, err := parseRange(r); err != nil {
			return fmt.Errorf("%q is not an IP address or CIDR range", r)
		}
	}
	for _, d := range slices.Concat(n.EmailDomains, n.UPNSuffixes) {
		if !namepolicy.ValidDNSName(d) {
			return fmt.Errorf("%q is not a domain", d)
		}
	}
	for _, p := range n.URIPrefixes {
		u, err := url.Parse(p)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%q must start with a URI scheme", p)
		}
		if strings.HasPrefix(strings.ToLower(p), sidURI+"s-") && strings.HasSuffix(p, "-") {
			return fmt.Errorf("URI prefix %q ends inside a Windows security identifier. Enter the complete SID", p)
		}
		if u.User != nil || strings.ContainsAny(p, "?#") || dotSegments(u) {
			return fmt.Errorf("%q must be a scheme, a host and a path without user, query, fragment or dot segments", p)
		}
	}
	for field, values := range n.Subject {
		if !slices.Contains(subjectFields, field) {
			return fmt.Errorf("subject field %q is not one of %s", field, strings.Join(subjectFields, ", "))
		}
		if len(values) > 200 || slices.ContainsFunc(values, func(v string) bool { return !cleanText(v, fieldLimit(field)) }) {
			return fmt.Errorf("the values of subject field %s are too long or too many", field)
		}
	}
	return nil
}

func parseRange(s string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

func inRange(r, value string) bool {
	addr, err := netip.ParseAddr(value)
	p, bad := parseRange(r)
	return err == nil && bad == nil && p.Contains(addr.Unmap())
}

// glob matches with an asterisk for any text, ignoring case.
func glob(pattern, value string) bool {
	parts := strings.Split(strings.ToLower(pattern), "*")
	value = strings.ToLower(value)
	if len(parts) == 1 {
		return parts[0] == value
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(value, part)
		if i < 0 {
			return false
		}
		value = value[i+len(part):]
	}
	return strings.HasSuffix(value, parts[len(parts)-1])
}

func matches(patterns []string, value string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return glob(p, value) })
}

// atDomain allows exactly one at sign, and no other character that looks like
// one. Programs disagree about which one of several separates the domain.
func atDomain(domains []string, value string) bool {
	local, domain, ok := strings.Cut(value, "@")
	return ok && local != "" && !strings.ContainsAny(local, " \t<>()[],;:\\\"\uff20\ufe6b") && slices.Contains(domains, strings.ToLower(domain))
}

// uriWithin says whether value lies below prefix. A prefix that is only a scheme
// allows every URI of that scheme.
func uriWithin(prefix, value string) bool {
	p, err := url.Parse(prefix)
	if err != nil {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Scheme != p.Scheme || dotSegments(u) {
		return false
	}
	switch {
	case p.Opaque != "":
		return below(p.Opaque, u.Opaque)
	case p.Host == "" && p.Path == "":
		return true
	default:
		return u.Opaque == "" && strings.EqualFold(u.Host, p.Host) && below(p.EscapedPath(), u.EscapedPath())
	}
}

// below compares whole parts, so that /printers does not allow /printers-2.
func below(prefix, value string) bool {
	rest, ok := strings.CutPrefix(value, prefix)
	return ok && (prefix == "" || rest == "" || strings.ContainsAny(prefix[len(prefix)-1:], "/:") || rest[0] == '/' || rest[0] == ':')
}

// dotSegments finds parts that a reader of the URI may resolve to another path.
func dotSegments(u *url.URL) bool {
	path := u.Path + u.Opaque
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	return strings.Contains(path, "\\") || slices.ContainsFunc(strings.Split(path, "/"), func(part string) bool { return part == "." || part == ".." })
}

func (n Names) allowsDNS(name string) bool {
	return slices.ContainsFunc(n.DNS, func(p string) bool { return namepolicy.MatchesDNSPattern(name, p) })
}

// allowAsSent checks a request against the profile. It does not say that Intune
// has confirmed the names it manages, see checkConfirmed.
func (p Profile) allowAsSent(r *request) error {
	if !slices.Contains(p.KeyTypes, r.keyType) {
		return refuse(wire.BadAlg, causeKeyType)
	}
	if err := p.checkMark(r.identity); err != nil {
		return err
	}
	cn := r.identity.commonName()
	covered := cn == ""
	for _, san := range r.identity.SANs {
		ok := false
		switch san.Type {
		case pki.SANDNS:
			ok = p.Names.allowsDNS(san.Value)
		case pki.SANIP:
			ok = slices.ContainsFunc(p.Names.IPRanges, func(r string) bool { return inRange(r, san.Value) })
		case pki.SANEmail:
			ok = atDomain(p.Names.EmailDomains, san.Value)
		case pki.SANUPN:
			ok = atDomain(p.Names.UPNSuffixes, san.Value)
		case pki.SANURI:
			ok = slices.ContainsFunc(p.Names.URIPrefixes, func(prefix string) bool { return uriWithin(prefix, san.Value) })
		}
		if !ok {
			return refuse(wire.BadRequest, causeName)
		}
		covered = covered || strings.EqualFold(san.Value, cn)
	}
	switch listed := matches(p.Names.CommonNames, cn); {
	case cn == "":
	case !p.manages(managedCommonName) && !covered && !listed, p.manages(managedCommonName) && len(p.Names.CommonNames) != 0 && !listed:
		return refuse(wire.BadRequest, causeName)
	case p.manages(managedCommonName) && p.forServers() && !covered && !listed && !p.Names.allowsDNS(cn) && !uuid.MatchString(strings.ToLower(cn)):
		// Old programs read the common name as the name of a server.
		return refuse(wire.BadRequest, causeServerName)
	}
	for _, a := range r.identity.Subject {
		if a.Type == "CN" || p.isMark(a) {
			continue
		}
		if list := p.Names.Subject[a.Type]; !matches(list, a.Value) && (len(list) != 0 || !p.manages(managedSubject)) {
			return refuse(wire.BadRequest, causeSubject+":"+a.Type)
		}
	}
	return p.checkShape(r)
}

func (s Settings) usage() templates.Policy {
	return templates.Policy{KeyUsages: s.KeyUsages, ExtendedKeyUsages: s.ExtendedUsage, ValidityDays: s.ValidityDays}
}
