package scep

import (
	"bytes"
	"context"
	"crypto/sha1" // a key identifier, not a signature
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// An AD CS CA gets the CSR of the device unchanged, through a Windows agent. The
// template decides about the content of the certificate, and it may take names
// from the request. So everything in the CSR is checked before it is sent, and
// everything in the certificate before the device gets it.

// The reasons for which an order at an AD CS CA ended without a certificate for
// the device. After all but OrderNotSent the CA has seen the CSR, and the same
// CSR is never sent again.
const (
	OrderDenied         = "adcs_denied"
	OrderUnusable       = "adcs_certificate"
	OrderProfileChanged = "adcs_profile_changed"
	OrderFailed         = "adcs_failed"
	OrderClosed         = "adcs_closed"
	OrderNotSent        = "adcs_not_sent"
	OrderRepeated       = "adcs_repeated" // the CA had the CSR before, for another request
)

var finalOrders = []string{OrderDenied, OrderUnusable, OrderProfileChanged, OrderFailed, OrderClosed}

// ErrDeviceOrder says that the profile does not allow an order any more.
var ErrDeviceOrder = fmt.Errorf("%w: the enrollment profile no longer allows this request", approval.ErrUnavailable)

// sidURI starts the alternative name that maps a certificate to a Windows
// account like the extension does (KB5014754).
const sidURI = "tag:microsoft.com,2022-09-14:sid:"

var (
	oidExtendedUsage  = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidSubjectKeyID   = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidSMIME          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 15}
	oidApplications   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 10} // the Microsoft form of extended key usage
	oidAccountSID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}
	oidExtensions     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidStandard       = asn1.ObjectIdentifier{2, 5, 29} // the extensions of X.509
	refusedAttributes = []asn1.ObjectIdentifier{        // more attributes that AD CS reads extensions from
		{1, 3, 6, 1, 4, 1, 311, 2, 1, 14}, // Microsoft's own list of extensions
		{1, 3, 6, 1, 4, 1, 311, 13, 1},    // the certificate to renew
	}
	refusedExtensions = []asn1.ObjectIdentifier{ // Microsoft's own that AD CS reads, or copies by default
		{1, 3, 6, 1, 4, 1, 311, 20, 2},    // template, by name
		{1, 3, 6, 1, 4, 1, 311, 21, 7},    // template, by identifier
		{1, 3, 6, 1, 4, 1, 311, 21, 1},    // version of the CA
		{1, 3, 6, 1, 4, 1, 311, 21, 2},    // previous certificate of the CA
		{1, 3, 6, 1, 4, 1, 311, 21, 11},   // application policy mappings
		{1, 3, 6, 1, 4, 1, 311, 21, 12},   // application policy constraints
		{1, 3, 6, 1, 4, 1, 311, 10, 9, 1}, // cross-certificate distribution points
	}
	// attested is the policy that AD CS adds to a certificate for a key in a TPM.
	// Its last number says how the CA was convinced.
	attested     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 30}
	oidNameValue = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 1}
	usageOIDs    = map[string]asn1.ObjectIdentifier{"server_auth": {1, 3, 6, 1, 5, 5, 7, 3, 1}, "client_auth": {1, 3, 6, 1, 5, 5, 7, 3, 2}}
)

// ordered says that another CA issues the certificates, through a job.
func (p Profile) ordered() bool { return p.Issuer != issuerVernimp }

// allow checks a request against the profile. A DNS common name without any
// alternative name is added as one, because verifiers ignore the common name. An
// AD CS CA gets the request unchanged, so nothing can be added to it there.
func (p Profile) allow(r *request) error {
	if p.Issuer == issuerADCS {
		if p.Authorization != AuthIntune && slices.ContainsFunc(r.identity.SANs, namesAccount) {
			return refuse(wire.BadRequest, causeAccount)
		}
	} else if cn := r.identity.commonName(); len(r.identity.SANs) == 0 && namepolicy.ValidDNSName(cn) && p.Names.allowsDNS(cn) {
		r.identity.SANs = []pki.SAN{{Type: pki.SANDNS, Value: strings.ToLower(cn)}}
	}
	return p.allowAsSent(r)
}

// namesAccount finds the identifier of a Windows account. Only Intune vouches
// for one, and then the profile still has to list the prefix.
func namesAccount(san pki.SAN) bool {
	return san.Type == pki.SANURI && strings.HasPrefix(strings.ToLower(san.Value), sidURI)
}

// checkContent refuses whatever in a CSR is known to make AD CS issue something
// else than the profile says. Clients also send parts that request nothing, and
// new versions of Windows send new ones, so an unknown part passes.
// CheckDeviceCertificate then sees that it had no effect.
func (s Settings) checkContent(csr *x509.CertificateRequest) error {
	bad := refuse(wire.BadRequest, causeContent)
	refused := func(id asn1.ObjectIdentifier) error { return refuse(wire.BadRequest, causeContent+":"+id.String()) }
	var body struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	if rest, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &body); err != nil || len(rest) != 0 {
		return bad
	}
	// crypto/x509 passes over attributes it does not know or cannot read.
	seen := map[string]bool{}
	for _, raw := range body.Attributes {
		var a struct {
			ID     asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}
		if rest, err := asn1.Unmarshal(raw.FullBytes, &a); err != nil || len(rest) != 0 {
			return bad
		}
		if seen[a.ID.String()] || slices.ContainsFunc(refusedAttributes, a.ID.Equal) ||
			a.ID.Equal(oidExtensions) && len(a.Values) != 1 || a.ID.Equal(oidNameValue) && !isValidityPeriod(a.Values) {
			return refused(a.ID)
		}
		seen[a.ID.String()] = true
	}
	for _, e := range csr.Extensions {
		switch {
		case e.Id.Equal(oidAccountSID):
			return refuse(wire.BadRequest, causeAccount)
		case e.Id.Equal(oidSAN), e.Id.Equal(oidBasicConstraints), e.Id.Equal(oidSMIME):
		case e.Id.Equal(oidSubjectKeyID):
			// The value may be wrong: certmonger hashes the wrong memory. An
			// updated CA replaces it, and a certificate that carries it is
			// withheld.
			if len(keyIdentifier(e.Value)) == 0 {
				return bad
			}
		case e.Id.Equal(oidKeyUsage):
			var bits asn1.BitString
			if rest, err := asn1.Unmarshal(e.Value, &bits); err != nil || len(rest) != 0 || bits.BitLength > 9 {
				return bad
			}
			var usage x509.KeyUsage
			for i := range bits.BitLength {
				usage |= x509.KeyUsage(bits.At(i) << i)
			}
			if !s.allowsKeyUsage(usage) {
				return bad
			}
		case e.Id.Equal(oidExtendedUsage):
			var usages []asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(e.Value, &usages); err != nil || len(rest) != 0 || !s.allowsUsages(usages) {
				return bad
			}
		case e.Id.Equal(oidApplications):
			if !s.allowsApplications(e.Value) {
				return bad
			}
		case unknownExtension(e.Id):
		default:
			return refused(e.Id)
		}
	}
	return nil
}

// knownContent says whether checkContent refuses a part for what it is. Older
// versions also stored the identifiers of parts that pass now.
func knownContent(id string) bool {
	return strings.HasPrefix(id, oidStandard.String()+".") ||
		slices.ContainsFunc(slices.Concat(refusedAttributes, refusedExtensions, []asn1.ObjectIdentifier{oidExtensions, oidNameValue}),
			func(known asn1.ObjectIdentifier) bool { return known.String() == id })
}

// unknownExtension says that VERNIMP does not know the extension. It passes in
// a request, but the CA must not copy it into the certificate.
func unknownExtension(id asn1.ObjectIdentifier) bool {
	standard := len(id) > len(oidStandard) && id[:len(oidStandard)].Equal(oidStandard)
	return !standard && !slices.ContainsFunc(append(refusedExtensions, oidAccountSID, oidApplications, oidSMIME), id.Equal)
}

// isValidityPeriod says whether the values are the validity period that Intune
// makes Windows ask for, and nothing else. AD CS reads such pairs like the
// attributes of a request, so others could name an account or a template. It
// uses this one only if EDITF_ATTRIBUTEENDDATE is set, and then only to shorten
// what the template gives.
func isValidityPeriod(values []asn1.RawValue) bool {
	text := func(v asn1.RawValue) string {
		if v.Class != asn1.ClassUniversal || v.Tag != asn1.TagBMPString {
			return ""
		}
		// encoding/asn1 would drop a NUL at the end, which AD CS could read.
		var s []byte
		for i, b := range v.Bytes {
			if i%2 == 1 {
				s = append(s, b)
			} else if b != 0 {
				return ""
			}
		}
		if len(v.Bytes)%2 != 0 {
			return ""
		}
		return string(s)
	}
	found := map[string]string{}
	for _, v := range values {
		var pair []asn1.RawValue
		if rest, err := asn1.Unmarshal(v.FullBytes, &pair); err != nil || len(rest) != 0 || len(pair) != 2 {
			return false
		}
		found[text(pair[0])] = text(pair[1])
	}
	return len(values) == 2 && slices.Contains([]string{"Days", "Months", "Years"}, found["ValidityPeriod"]) && periodUnits.MatchString(found["ValidityPeriodUnits"])
}

var periodUnits = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)

// keyIdentifier reads the extension Subject Key Identifier. It is empty unless
// the value has the length of a SHA-1 or SHA-256 hash.
func keyIdentifier(extension []byte) []byte {
	var id []byte
	if rest, err := asn1.Unmarshal(extension, &id); err != nil || len(rest) != 0 || len(id) != sha1.Size && len(id) != sha256.Size {
		return nil
	}
	return id
}

// identifiesKey says whether the extension Subject Key Identifier has a value
// that is computed from the key: SHA-1 or SHA-256 of the key bits or of the
// whole public key, SHA-256 also cut to 20 bytes (RFC 5280 and RFC 7093).
// Active Directory can map a certificate to an account by this value, so no
// device may get a certificate with one it chose (CVE-2025-27740).
func identifiesKey(extension, public []byte) bool {
	id := keyIdentifier(extension)
	if len(id) == 0 {
		return false
	}
	var key struct {
		Algorithm asn1.RawValue
		Bits      asn1.BitString
	}
	if rest, err := asn1.Unmarshal(public, &key); err != nil || len(rest) != 0 {
		return false
	}
	for _, from := range [][]byte{key.Bits.Bytes, public} {
		short, long := sha1.Sum(from), sha256.Sum256(from)
		if bytes.Equal(id, short[:]) || bytes.Equal(id, long[:]) || bytes.Equal(id, long[:20]) {
			return true
		}
	}
	return false
}

func (s Settings) allowsKeyUsage(usage x509.KeyUsage) bool {
	allowed := x509.KeyUsageDigitalSignature
	if slices.Contains(s.KeyUsages, "key_encipherment") {
		allowed |= x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement
	}
	return usage&^allowed == 0
}

func (s Settings) allowsUsages(usages []asn1.ObjectIdentifier) bool {
	return len(usages) != 0 && !slices.ContainsFunc(usages, func(id asn1.ObjectIdentifier) bool {
		return !slices.ContainsFunc(s.ExtendedUsage, func(name string) bool { return usageOIDs[name].Equal(id) })
	})
}

// allowsApplications reads the application policies. Windows gives them
// priority over the extended key usage.
func (s Settings) allowsApplications(value []byte) bool {
	var policies []struct {
		ID         asn1.ObjectIdentifier
		Qualifiers asn1.RawValue `asn1:"optional"`
	}
	if rest, err := asn1.Unmarshal(value, &policies); err != nil || len(rest) != 0 {
		return false
	}
	var usages []asn1.ObjectIdentifier
	for _, p := range policies {
		usages = append(usages, p.ID)
	}
	return s.allowsUsages(usages)
}

// checkADCS checks a profile whose certificates an AD CS CA issues.
func (s *Server) checkADCS(ctx context.Context, q store.Querier, ca store.CAProfile, in *ProfileInput) (store.CAProfile, error) {
	if in.RenewalDays == 0 {
		in.RenewalDays = 30
	}
	in.Template, in.DNSProfileIDs = strings.TrimSpace(in.Template), nil
	days := in.ValidityDays
	in.normalize()
	if err := s.restrictToADCS(ctx, q, ca.ID, in.Settings); err != nil {
		return ca, err
	}
	// The template sets the validity. The remaining rules are those of every profile.
	in.ValidityDays = 1825
	err := in.validate()
	in.ValidityDays = days
	if err != nil {
		return ca, input(err.Error())
	}
	return ca, nil
}

func (s *Server) restrictToADCS(ctx context.Context, q store.Querier, ca string, in Settings) error {
	p, err := store.GetADCSProfile(ctx, q, ca)
	if err != nil {
		return err
	}
	switch {
	case !workerchan.ValidEnrollmentPair(p.CAConfig, in.Template):
		return input("enter the name of the AD CS template, as in certtmpl.msc under Template name")
	case in.Authorization == AuthStatic:
		return input("a device sends its challenge inside the certificate request, which goes to the AD CS CA. Use one-time challenges, Intune or manual approval instead of a shared challenge")
	case in.ValidityDays != 0:
		return input("the AD CS template sets the validity. Leave validityDays empty")
	case len(in.ExtendedUsage) == 0:
		return input("choose the certificate uses that the AD CS template gives: client_auth, server_auth or both")
	case slices.ContainsFunc(in.Names.URIPrefixes, func(p string) bool { return strings.ContainsAny(p, "%@\\ ") }):
		return input("with AD CS a URI prefix cannot contain spaces or the characters % @ \\")
	}
	return nil
}

// limits returns the entries of the profile that allow a request. Where Intune
// alone allowed a value, that value is the limit.
func (s Settings) limits(r *request) approval.DeviceLimits {
	out := approval.DeviceLimits{Usages: s.ExtendedUsage}
	first := func(to *[]string, entries []string, allows func(string) bool, write func(string) string) {
		if i := slices.IndexFunc(entries, allows); i >= 0 {
			if entry := write(entries[i]); !slices.Contains(*to, entry) {
				*to = append(*to, entry)
			}
		}
	}
	same := func(entry string) string { return entry }
	or := func(kind string, entries []string, value string) []string {
		if len(entries) == 0 && s.manages(kind) {
			return []string{value}
		}
		return entries
	}
	cn := r.identity.commonName()
	named := cn == ""
	for _, san := range r.identity.SANs {
		named = named || strings.EqualFold(san.Value, cn)
		domain := func(entry string) bool { return atDomain([]string{entry}, san.Value) }
		switch san.Type {
		case pki.SANDNS:
			name := strings.ToLower(san.Value)
			if i := slices.IndexFunc(s.Names.DNS, func(p string) bool { return p != name && namepolicy.MatchesDNSPattern(name, p) }); i >= 0 {
				first(&out.DNSSuffixes, s.Names.DNS[i:i+1], func(string) bool { return true }, func(p string) string { return strings.TrimPrefix(p, "*.") })
			} else {
				first(&out.DNSNames, s.Names.DNS, func(p string) bool { return p == name }, same)
			}
		case pki.SANIP:
			first(&out.IPRanges, s.Names.IPRanges, func(p string) bool { return inRange(p, san.Value) }, same)
		case pki.SANEmail:
			first(&out.EmailDomains, s.Names.EmailDomains, domain, same)
		case pki.SANUPN:
			first(&out.UPNSuffixes, s.Names.UPNSuffixes, domain, same)
		case pki.SANURI:
			first(&out.URIPrefixes, s.Names.URIPrefixes, func(p string) bool { return uriWithin(p, san.Value) }, same)
		}
	}
	if !named {
		first(&out.CommonNames, or(managedCommonName, s.Names.CommonNames, cn), func(p string) bool { return glob(p, cn) }, same)
	}
	for _, a := range r.identity.Subject {
		if a.Type != "CN" {
			first(&out.Subject, or(managedSubject, s.Names.Subject[a.Type], a.Value), func(p string) bool { return glob(p, a.Value) }, func(p string) string { return a.Type + "=" + p })
		}
	}
	return out
}

// limits adds the mark of the profile, so that the agent needs to know nothing
// about it.
func (p Profile) limits(r *request) approval.DeviceLimits {
	out := p.Settings.limits(r)
	if mark := "OU=" + p.ID; len(p.managed()) != 0 && !slices.Contains(out.Subject, mark) {
		out.Subject = append(out.Subject, mark)
	}
	return out
}

// complete adds what depends on the AD CS profile of the CA.
func (s *Server) complete(ctx context.Context, q store.Querier, p *Profile) error {
	if p.Issuer != issuerADCS {
		return nil
	}
	if p.RegistrationCertificateID != "" {
		if _, err := s.completeRegistration(ctx, q, p); err != nil {
			return err
		}
	}
	if p.GrantState == approval.StateActive {
		scope, err := s.grantScope(ctx, q, *p)
		if err != nil {
			return err
		}
		err = s.ca.Approvals.CheckSCEPEnrollment(ctx, q, p.GrantID, scope)
		if errors.Is(err, approval.ErrUnavailable) {
			p.GrantState = approval.StateScopeChanged
			if p.Status == "active" || p.Status == "registration_needed" {
				p.Status = "grant_needed"
			}
		} else if err != nil {
			return err
		}
	}
	if p.Status != "active" {
		return nil
	}
	settings, err := store.GetADCSProfile(ctx, q, p.CAID)
	if err != nil {
		return err
	}
	approved := settings.HostIDs
	if p.GrantID != "" {
		if approved, err = s.ca.Approvals.ApprovedAgents(ctx, q, p.GrantID, p.CAID, settings.HostIDs); err != nil {
			return err
		}
	}
	p.Status = "agent_update_needed"
	for _, id := range settings.HostIDs {
		host, err := workerchan.GetHost(ctx, q, id)
		if err != nil {
			return err
		}
		if !slices.Contains(approved, id) {
			p.UnapprovedAgents = append(p.UnapprovedAgents, host.Label())
		} else if host.SupportsDeviceEnrollment() && (p.Authorization != AuthIntune || host.SupportsWindowsRequest()) {
			p.Status = "active"
		}
	}
	return nil
}

// DeviceOrder checks an order against its request and the profile as they are
// now. The caller runs it before every submission. An error that is
// ErrDeviceOrder means that the order must not be sent any more.
func (s *Server) DeviceOrder(ctx context.Context, q store.Querier, job engine.Job) (approval.DeviceOrder, error) {
	var out approval.DeviceOrder
	p, row, err := s.deviceRequest(ctx, q, job)
	if err != nil {
		return out, err
	}
	csr, err := s.deviceCSR(ctx, q, job, row)
	if err != nil {
		return out, err
	}
	if _, err = s.issuer(ctx, q, p); err == nil {
		err = errors.Join(p.allow(csr), p.checkContent(csr.csr), p.checkConfirmed(row.material))
	}
	if err == nil && row.kind != "17" {
		err = s.checkRevoked(ctx, q, p.ID, row.key, "")
	} else if err == nil {
		var signer string
		if err := q.QueryRowContext(ctx, "SELECT COALESCE((SELECT key_hash FROM scep_requests WHERE version_id=?),'')", row.replaces).Scan(&signer); err != nil {
			return out, err
		}
		if err = s.checkRevoked(ctx, q, p.ID, row.key, signer); err == nil {
			err = s.checkLine(ctx, q, p, row.replaces, false)
		}
	}
	var no *refusal
	if errors.As(err, &no) || errors.Is(err, ErrConflict) || errors.Is(err, ErrInput) ||
		(err == nil && (!p.Enabled || p.stopped != 0 || row.state != stateIssuing || job.Params[approval.SCEPTemplateParam] != p.Template)) {
		return out, ErrDeviceOrder
	}
	if err != nil {
		return out, err
	}
	out.Grant, out.Limits = p.GrantID, p.limits(csr)
	out.Scope, err = s.grantScope(ctx, q, p)
	return out, err
}

func (s *Server) deviceRequest(ctx context.Context, q store.Querier, job engine.Job) (Profile, record, error) {
	row, err := scanRecord(q.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE job_id=? AND profile_id=? AND certificate_id=?",
		job.ID, job.Params[approval.SCEPProfileParam], job.SubjectID))
	if errors.Is(err, store.ErrNotFound) {
		return Profile{}, row, ErrDeviceOrder
	}
	if err != nil {
		return Profile{}, row, err
	}
	p, err := s.profile(ctx, q, row.profile)
	if err == nil && p.Issuer != issuerADCS {
		err = ErrDeviceOrder
	}
	return p, row, err
}

// deviceCSR returns the CSR the agent sends. It must be the one that was
// authorized.
func (s *Server) deviceCSR(ctx context.Context, q store.Querier, job engine.Job, row record) (*request, error) {
	var der []byte
	err := q.QueryRowContext(ctx, "SELECT csr_der FROM adcs_requests WHERE job_id=?", job.ID).Scan(&der)
	if errors.Is(err, sql.ErrNoRows) {
		der, err = store.CertificatePublicCSR(ctx, q, job.SubjectID)
	}
	if err != nil {
		return nil, err
	}
	csr, err := parseCSR(der, true)
	if err != nil || csr.hash != row.hash || csr.key != row.key || !csr.identity.equal(row.identity) {
		return nil, ErrDeviceOrder
	}
	return csr, nil
}

// CheckDeviceCertificate says why a device must not get a certificate that an
// AD CS CA issued for its order. The template can add, drop or replace what the
// CSR asked for. profileChanged is true only when the certificate matches the
// request and usages, and the stored request itself no longer fits the profile.
func (s *Server) CheckDeviceCertificate(ctx context.Context, q store.Querier, job engine.Job, leaf *x509.Certificate) (why string, profileChanged bool, err error) {
	p, row, err := s.deviceRequest(ctx, q, job)
	if err != nil {
		return "", false, err
	}
	if digestOf(leaf.RawSubjectPublicKeyInfo) != row.key {
		return "AD CS returned a certificate for a different key", false, nil
	}
	if leaf.IsCA {
		return "AD CS returned a CA certificate", false, nil
	}
	const names = "AD CS returned names that differ from the request. Set the subject of the template to Supply in the request"
	issued := request{keyType: row.keyType}
	if issued.identity.Subject, _, err = parseSubject(leaf.RawSubject); err != nil {
		return names, false, nil
	}
	csr, err := s.deviceCSR(ctx, q, job, row)
	if err != nil {
		return "", false, err
	}
	hasKeyUsage := false
	for _, e := range leaf.Extensions {
		// The template may set the same extension to a value of its own.
		copied := func(asked pkix.Extension) bool { return asked.Id.Equal(e.Id) && bytes.Equal(asked.Value, e.Value) }
		if unknownExtension(e.Id) && slices.ContainsFunc(csr.csr.Extensions, copied) {
			return "AD CS copied an extension from the request that VERNIMP does not know (" + e.Id.String() + ")", false, nil
		}
		switch {
		case e.Id.Equal(oidSAN):
			issued.identity.SANs, err = parseSANs(&x509.CertificateRequest{DNSNames: leaf.DNSNames, EmailAddresses: leaf.EmailAddresses,
				IPAddresses: leaf.IPAddresses, URIs: leaf.URIs}, e.Value)
			if err != nil {
				return names, false, nil
			}
		case e.Id.Equal(oidAccountSID):
			return "AD CS added a Windows account identifier (SID) to the certificate, which can then sign in as that account", false, nil
		case e.Id.Equal(oidSubjectKeyID):
			if !identifiesKey(e.Value, leaf.RawSubjectPublicKeyInfo) {
				return workerchan.ForeignKeyIdentifier, false, nil
			}
		case e.Id.Equal(oidKeyUsage):
			hasKeyUsage = true
		case e.Id.Equal(oidApplications):
			if !p.allowsApplications(e.Value) {
				return "AD CS returned application policies that the enrollment profile does not allow", false, nil
			}
		}
	}
	// A template may leave out a subject field, but it may not add one.
	requested := row.identity
	extra := slices.ContainsFunc(issued.identity.Subject, func(a attribute) bool { return !slices.Contains(requested.Subject, a) })
	issuedNames, wanted := issued.identity, requested
	issuedNames.Subject, wanted.Subject = nil, nil
	if extra || issued.identity.commonName() != requested.commonName() || !issuedNames.equal(wanted) {
		return names, false, nil
	}
	usages := slices.Clone(leaf.UnknownExtKeyUsage)
	for _, u := range leaf.ExtKeyUsage {
		id := asn1.ObjectIdentifier{0}
		switch u {
		case x509.ExtKeyUsageServerAuth:
			id = usageOIDs["server_auth"]
		case x509.ExtKeyUsageClientAuth:
			id = usageOIDs["client_auth"]
		}
		usages = append(usages, id)
	}
	// The CA can take the word of whoever sends the request for that. Here this is
	// the agent, which knows nothing about the key.
	for _, policy := range leaf.PolicyIdentifiers {
		if last := len(attested) - 1; len(policy) == len(attested) && policy[:last].Equal(attested[:last]) && policy[last] >= attested[last] && policy[last] <= attested[last]+2 {
			return "AD CS says in the certificate that the key is in a TPM, which nobody has checked. Turn off key attestation on the template", false, nil
		}
	}
	if !p.allowsUsages(usages) {
		return "AD CS returned an extended key usage that the enrollment profile does not allow, or none. Set only the allowed usages on the template", false, nil
	}
	if !hasKeyUsage || leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) == 0 || !p.allowsKeyUsage(leaf.KeyUsage) {
		return "AD CS returned a key usage that the enrollment profile does not allow, or none", false, nil
	}
	// Whenever the profile manages names, AD CS must return the profile mark
	// exactly once, independent of any other name or list rule.
	if p.checkMark(issued.identity) != nil {
		return "AD CS returned a subject without the ID of the enrollment profile (OU=" + p.ID + "), or with it more than once. The CA and the template must take the subject over from the request", false, nil
	}
	// The certificate matches the request and usages. If the stored request itself
	// no longer fits the profile, withhold only this certificate without stopping
	// the profile for other devices.
	if p.allow(csr) != nil || p.checkConfirmed(row.material) != nil {
		return "The profile was changed while the CA worked on this request", true, nil
	}
	if p.allow(&issued) != nil {
		return "AD CS returned names that the enrollment profile does not allow", false, nil
	}
	return "", false, nil
}

// finalOrder refuses a CSR that a CA already had, whatever became of it.
// Sending it again would be a second submission of one request. A request that
// is still open, or whose certificate the device may fetch again, was answered
// before.
func (s *Server) finalOrder(ctx context.Context, q store.Querier, p Profile, r *request) error {
	if p.Issuer != issuerADCS {
		return nil
	}
	var cause string
	err := q.QueryRowContext(ctx, `SELECT CASE WHEN q.profile_id=?1 AND q.state='refused' THEN q.cause ELSE '' END FROM adcs_requests a LEFT JOIN scep_requests q ON q.job_id=a.job_id
		WHERE a.csr_der=?2 AND a.state<>'refused' ORDER BY a.rowid DESC LIMIT 1`, p.ID, r.csr.Raw).Scan(&cause)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if slices.Contains(finalOrders, cause) {
		return &refusal{info: wire.BadRequest, cause: cause, recorded: true}
	}
	return refuse(wire.BadRequest, OrderRepeated)
}

// RecordRevocation notes that an administrator revoked the certificate of a
// request at the AD CS CA. VERNIMP cannot do that itself. From then on the
// certificate counts as revoked and renews nothing.
func (s *Server) RecordRevocation(ctx context.Context, actor, profile, id string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, profile)
		if err != nil {
			return err
		}
		row, err := scanRecord(tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE id=? AND profile_id=?", id, profile))
		if err != nil {
			return err
		}
		if p.Issuer != issuerADCS || row.state != stateIssued {
			return conflict("only a certificate that an AD CS CA issued for this profile can be marked as revoked")
		}
		result, err := tx.ExecContext(ctx, "UPDATE adcs_requests SET revoked_ms=? WHERE job_id=? AND revoked_ms IS NULL", store.Ms(s.now()), row.job)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err // recorded before
		}
		return s.event(ctx, tx, actor, p.Protocol+".revocation_recorded", profile, map[string]any{"request": id, "certificate": row.certificate, "version": row.version})
	})
}
