package scep

import (
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

//go:embed intune_setup.ps1
var intuneSetup string

// intuneValues is the line of the script that the values of a profile replace.
const intuneValues = "    $v = @{} # values\n"

// intuneDevice stands for the ID of the device in Entra ID. Whoever uses the
// device cannot choose it, unlike the name of the device.
const (
	intuneDevice       = "{{AAD_Device_ID}}"
	intuneDeviceLength = 36
)

// intunePlain are the characters around the device ID that mean nothing special
// in a subject or to Intune.
var intunePlain = regexp.MustCompile(`^[A-Za-z0-9 ._-]*$`)

var errIntuneExpired = conflict("the certificate for the app registration has expired. Create a new one first")

// IntuneScript connects a profile to an Entra tenant. It holds no secret.
type IntuneScript struct {
	Script string `json:"script"`
	// Connection is what the script for reading the profiles belongs to.
	Connection *IntuneConnection `json:"connection,omitempty"`
	// AppName is the name of the app registration that the script creates. A
	// connected profile has one already.
	AppName string `json:"appName,omitempty"`
	// CertificateProfiles and SCEPProfile name the profiles in Intune.
	CertificateProfiles []string `json:"certificateProfiles,omitempty"`
	SCEPProfile         string   `json:"scepProfile,omitempty"`
	Subject             string   `json:"subject,omitempty"`
	// RenewalThreshold is the share of the lifetime, in percent, that is left when
	// Windows starts to renew with that SCEP profile. ValiditySeconds is the
	// lifetime, 0 if VERNIMP does not know it. An AD CS template has it, and
	// ValidityReadAt says when an agent last read that.
	RenewalThreshold int        `json:"renewalThreshold,omitempty"`
	ValiditySeconds  int64      `json:"validitySeconds,omitempty"`
	ValidityReadAt   *time.Time `json:"validityReadAt,omitempty"`
	// Missing says why the script creates no profiles in Intune.
	Missing string `json:"missing,omitempty"`
	// Verify says what to compare in the SCEP profile before it is assigned.
	Verify string `json:"verify,omitempty"`
}

// intuneDevices are the values of the SCEP certificate profile for Windows.
type intuneDevices struct {
	subject, keyUsage string
	dnsName           string // the same name as alternative name, if the CA does not add it
	usages            [][2]string
	validity          time.Duration
	readAt            time.Time // when an agent read the validity
	threshold         int
	assumed           bool                // the validity is a guess
	chain             []*x509.Certificate // the issuing CA through its root
}

// IntuneScript writes the script for the saved settings of a profile.
func (s *Server) IntuneScript(ctx context.Context, id string) (IntuneScript, error) {
	p, err := s.Profile(ctx, id)
	if err != nil {
		return IntuneScript{}, err
	}
	if p.Authorization != AuthIntune {
		return IntuneScript{}, input("this profile does not use Intune")
	}
	if p.IntuneCertificate == nil || !s.now().Before(p.IntuneCertificate.ExpiresAt) {
		return IntuneScript{}, errIntuneExpired
	}
	devices, missing, err := s.intuneDevices(ctx, p)
	if err != nil {
		return IntuneScript{}, err
	}
	return intuneScript(p, devices, missing)
}

// intuneDevices derives the profile for Windows devices, or says in words why
// it has to be made by hand.
func (s *Server) intuneDevices(ctx context.Context, p Profile) (d intuneDevices, missing string, err error) {
	var known []*x509.Certificate
	switch {
	case p.Issuer == issuerACME:
		return d, "Windows devices cannot use a profile with a public CA.", nil
	case p.URL == "":
		return d, "This server has no address for devices.", nil
	case p.Issuer == issuerVernimp:
		known, err = s.ca.Chain(ctx, s.db(), p.CAID)
	case p.RegistrationCertificateID == "":
		return d, "Windows devices need a registration certificate. Choose one in the settings of this profile.", nil
	default:
		known, err = s.registrationChain(ctx, p)
	}
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, errMissing) {
		return d, "The certificates of the issuing CA are not known yet.", nil
	}
	if err != nil {
		return d, "", err
	}
	if d.chain = pathToRoot(known); d.chain == nil {
		return d, "The root certificate of the issuing CA is not known.", nil
	}
	if d.subject, d.dnsName = p.intuneSubject(); d.subject == "" {
		if p.manages(managedCommonName) {
			return d, "Intune manages the common names, but none on the list of this profile fits a whole group of devices. Empty that list, or allow a name with an asterisk, for example Device-*.", nil
		}
		return d, "None of the allowed names fits a whole group of devices. Allow a common name with an asterisk, for example Device-*, or a DNS name with at most 28 characters after the asterisk, for example *.devices.example.test.", nil
	}
	// Intune offers no 3072, and Windows creates 4096 only outside the TPM.
	if !slices.Contains(p.KeyTypes, "rsa-2048") {
		return d, "Windows keeps the key in the TPM only with RSA 2048. Allow RSA 2048 in this profile. For RSA 4096 in software, create the Intune profile by hand.", nil
	}
	d.keyUsage = "digitalSignature"
	if slices.Contains(p.KeyUsages, "key_encipherment") {
		d.keyUsage = "keyEncipherment,digitalSignature"
	}
	for _, u := range []struct{ usage, name, oid string }{
		{"client_auth", "Client Authentication", "1.3.6.1.5.5.7.3.2"},
		{"server_auth", "Server Authentication", "1.3.6.1.5.5.7.3.1"},
	} {
		if slices.Contains(p.ExtendedUsage, u.usage) {
			d.usages = append(d.usages, [2]string{u.name, u.oid})
		}
	}
	// Intune renews when this share of the lifetime is left, in whole percent.
	// It has to lie inside the renewal window of the profile. If the CA issues for
	// a shorter time than the AD CS template says, Windows renews later, which
	// still lies inside.
	const day = 24 * time.Hour
	d.validity = time.Duration(p.ValidityDays) * day
	if p.Issuer == issuerADCS {
		if d.validity, d.readAt, err = s.templateValidity(ctx, p); err != nil {
			return d, "", err
		}
		if d.assumed = d.validity == 0; d.assumed {
			d.validity = 365 * day
		} else if d.validity < day {
			return d, "The certificates of the AD CS template are valid for less than a day, and Intune needs at least one day.", nil
		}
	}
	if d.threshold = min(20, int(100*int64(p.RenewalDays)*86400/int64(d.validity/time.Second))); d.threshold < 1 {
		return d, "Intune renews at the latest when 1 % of the validity is left. Make the renewal window of this profile longer.", nil
	}
	return d, "", nil
}

// templateValidity is the validity of the AD CS template and when it was last
// read. It is 0 unless the newest reading of every agent that has one says that
// the CA offers the template, with the same validity.
func (s *Server) templateValidity(ctx context.Context, p Profile) (validity time.Duration, newest time.Time, err error) {
	ca, err := store.GetADCSProfile(ctx, s.db(), p.CAID)
	if err != nil {
		return 0, newest, err
	}
	var seconds int64
	for _, host := range ca.HostIDs {
		_, at, directory, err := workerchan.Directory(ctx, s.db(), host)
		if err != nil {
			return 0, newest, err
		}
		if directory == nil {
			continue
		}
		read := offered(directory, ca.CAConfig, p.Template)
		if read == 0 || seconds != 0 && read != seconds {
			return 0, time.Time{}, nil
		}
		if seconds = read; at.After(newest) {
			newest = at
		}
	}
	return time.Duration(seconds) * time.Second, newest, nil
}

// offered is the validity of a template in seconds, or 0 if the CA does not offer
// it. "Never" is thousands of years. The CA then decides alone, so that is 0 too.
func offered(d *workerchan.DirectoryResult, config, template string) int64 {
	same := func(name string) bool { return strings.EqualFold(name, template) }
	if !slices.ContainsFunc(d.Authorities, func(ca workerchan.DirectoryCA) bool {
		return strings.EqualFold(ca.Config, config) && slices.ContainsFunc(ca.Templates, same)
	}) {
		return 0
	}
	i := slices.IndexFunc(d.Templates, func(t workerchan.DirectoryTemplate) bool { return same(t.Name) })
	if i < 0 || d.Templates[i].ValiditySeconds >= 100*365*86400 {
		return 0
	}
	return d.Templates[i].ValiditySeconds
}

// intuneSubject puts the device ID in place of the asterisk of the first allowed
// name that takes it. A VERNIMP CA adds a DNS common name as alternative name.
// AD CS gets the request unchanged, so there the device has to send both.
// A common name that Intune manages needs no pattern, so it is the ID alone. A
// profile with managed names also needs its mark, see checkMark.
func (p Profile) intuneSubject() (subject, dnsName string) {
	if subject, dnsName = p.intuneName(); subject != "" && len(p.managed()) != 0 {
		subject += ",OU=" + p.ID
	}
	return subject, dnsName
}

func (p Profile) intuneName() (subject, dnsName string) {
	if p.deviceIdentity() {
		return "CN=" + p.proven.mark + markSeparator + intuneDevice, ""
	}
	if p.manages(managedCommonName) && len(p.Names.CommonNames) == 0 {
		return "CN=" + intuneDevice, ""
	}
	for _, pattern := range p.Names.CommonNames {
		if strings.Count(pattern, "*") == 1 && len(pattern)-1+intuneDeviceLength <= 64 && intunePlain.MatchString(strings.Replace(pattern, "*", "", 1)) {
			return "CN=" + strings.Replace(pattern, "*", intuneDevice, 1), ""
		}
	}
	if p.manages(managedCommonName) { // the list of common names counts for every request
		return "", ""
	}
	for _, name := range p.Names.DNS {
		if domain, ok := strings.CutPrefix(name, "*"); ok && len(domain)+intuneDeviceLength <= 64 {
			if p.Issuer == issuerADCS {
				dnsName = intuneDevice + domain
			}
			return "CN=" + intuneDevice + domain, dnsName
		}
	}
	return "", ""
}

// pathToRoot follows the first certificate up to a self-signed one. It returns
// nil if the root is not among them.
func pathToRoot(certs []*x509.Certificate) []*x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	path := []*x509.Certificate{certs[0]}
	for !isRoot(path[len(path)-1]) {
		last := path[len(path)-1]
		i := slices.IndexFunc(certs, func(c *x509.Certificate) bool {
			return !slices.ContainsFunc(path, c.Equal) && last.CheckSignatureFrom(c) == nil
		})
		if i < 0 {
			return nil
		}
		path = append(path, certs[i])
	}
	return path
}

func isRoot(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// intuneScript puts the values of a profile into the script. Every value is a
// literal that PowerShell never expands.
func intuneScript(p Profile, d intuneDevices, missing string) (IntuneScript, error) {
	block, _ := pem.Decode([]byte(p.IntuneCertificate.PEM))
	if block == nil {
		return IntuneScript{}, errors.New("the certificate for the app registration is not PEM")
	}
	out := IntuneScript{Missing: missing}
	if p.deviceIdentity() {
		out.Subject, _ = p.intuneName() // also for somebody who makes the profile by hand
	}
	app := Intune{}
	if p.Intune != nil {
		app = *p.Intune
	} else {
		out.AppName = "VERNIMP " + p.Name
	}
	if missing == "" && d.assumed {
		out.Verify = fmt.Sprintf("VERNIMP does not know how long certificates of the AD CS template %s are valid, so the script assumes one year. Choose Edit on the profile page in VERNIMP, read the templates from Active Directory there, and copy the script again. Or correct the validity period and the renewal threshold in the SCEP profile before you assign it. This profile renews from %d days before expiry.", p.Template, p.RenewalDays)
	}
	var b strings.Builder
	line := func(depth int, format string, values ...any) {
		for i, v := range values {
			if text, ok := v.(string); ok {
				values[i] = quoted(text)
			}
		}
		fmt.Fprintf(&b, strings.Repeat("    ", depth)+format+"\n", values...)
	}
	line(1, "$v = @{")
	line(2, "TenantId = %s", app.TenantID)
	line(2, "ClientId = %s", app.ClientID)
	line(2, "ProfileId = %s", p.ID)
	line(2, "AppName = %s", out.AppName)
	line(2, "AppUniqueName = %s", "vernimp-"+p.ID)
	line(2, "Verify = %s", out.Verify)
	line(2, "Approve = $%t", p.Environment == store.EnvProduction && p.GrantState != approval.StateActive)
	if p.WithoutList {
		line(2, "ReadsProfiles = $%t", true)
	}
	if p.deviceIdentity() {
		line(2, "Marked = $%t", true)
	}
	line(2, "Certificate = %s", base64.StdEncoding.EncodeToString(block.Bytes))
	if missing == "" {
		line(2, "Certificates = @(")
		for i, c := range d.chain {
			root, kind := i == len(d.chain)-1, "issuing CA"
			switch {
			case root:
				kind = "root CA"
			case i > 0:
				kind = fmt.Sprintf("intermediate CA %d", i)
			}
			name, fingerprint := "VERNIMP "+p.Name+", "+kind, pki.Fingerprint(c)
			out.CertificateProfiles = append(out.CertificateProfiles, name)
			line(3, "@{ Name = %s; Root = $%t; File = %s; Marker = %s", name, root, "vernimp-"+fingerprint[:8]+".cer", "[VERNIMP "+p.ID+" "+fingerprint+"]")
			line(3, "   Data = %s }", base64.StdEncoding.EncodeToString(c.Raw))
		}
		line(2, ")")
		out.SCEPProfile, out.Subject = "VERNIMP "+p.Name+", device certificate", d.subject
		if out.RenewalThreshold = d.threshold; !d.assumed {
			out.ValiditySeconds = int64(d.validity / time.Second)
		}
		if !d.readAt.IsZero() {
			at := d.readAt.UTC()
			out.ValidityReadAt = &at
		}
		line(2, "Scep = @{")
		line(3, "Name = %s", out.SCEPProfile)
		line(3, "Marker = %s", "[VERNIMP "+p.ID+" SCEP]")
		line(3, "Subject = %s", d.subject)
		line(3, "DnsName = %s", d.dnsName)
		// Intune takes at most 24 months. The certificate itself may last longer.
		line(3, "ValidityDays = %d", min(730, int(d.validity/(24*time.Hour))))
		line(3, "RenewalThreshold = %d", d.threshold)
		line(3, "KeySize = %s", "size2048")
		line(3, "KeyUsage = %s", d.keyUsage)
		line(3, "ExtendedKeyUsages = @(")
		for _, u := range d.usages {
			line(4, "@{ name = %s; objectIdentifier = %s }", u[0], u[1])
		}
		line(3, ")")
		line(3, "Url = %s", p.URL)
		line(2, "}")
	}
	line(1, "}")
	before, after, ok := strings.Cut(intuneSetup, intuneValues)
	if !ok {
		return IntuneScript{}, errors.New("the Intune script has no place for the values")
	}
	out.Script = before + b.String() + after
	return out, nil
}

// quoted is a PowerShell literal in single quotes. PowerShell also ends such a
// literal at typographic quotes. A control or format character could act on
// the terminal the script is pasted into, so a space takes its place.
func quoted(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch {
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			r = ' '
		case r == '\'' || r >= '\u2018' && r <= '\u201b':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}
