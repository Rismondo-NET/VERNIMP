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
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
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

// IntuneScript connects a profile to an Entra tenant. It holds no secret.
type IntuneScript struct {
	Script string `json:"script"`
	// AppName is the name of the app registration that the script creates. A
	// connected profile has one already.
	AppName string `json:"appName,omitempty"`
	// CertificateProfiles and SCEPProfile name the profiles in Intune.
	CertificateProfiles []string `json:"certificateProfiles,omitempty"`
	SCEPProfile         string   `json:"scepProfile,omitempty"`
	Subject             string   `json:"subject,omitempty"`
	// Missing says why the script creates no profiles in Intune.
	Missing string `json:"missing,omitempty"`
	// Verify says what to compare in the SCEP profile before it is assigned.
	Verify string `json:"verify,omitempty"`
}

// intuneDevices are the values of the SCEP certificate profile for Windows.
type intuneDevices struct {
	subject, keySize, keyUsage string
	usages                     [][2]string
	validityDays, threshold    int
	chain                      []*x509.Certificate // the issuing CA through its root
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
		return IntuneScript{}, conflict("the certificate for the app registration has expired. Create a new one first")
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
	if d.subject = p.intuneSubject(); d.subject == "" {
		return d, "None of the allowed names fits a whole group of devices. Allow a common name with an asterisk, for example Device-*.", nil
	}
	for _, size := range []string{"2048", "4096"} { // Intune offers no 3072
		if d.keySize == "" && slices.Contains(p.KeyTypes, "rsa-"+size) {
			d.keySize = "size" + size
		}
	}
	if d.keySize == "" {
		return d, "Intune creates RSA keys with 2048 or 4096 bits. Allow one of them in this profile.", nil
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
	// It has to lie inside the renewal window of the profile. The AD CS template
	// sets its own validity, so a year is an assumption there.
	d.validityDays = 365
	if p.Issuer == issuerVernimp {
		d.validityDays = p.ValidityDays
	}
	if d.threshold = min(20, 100*p.RenewalDays/d.validityDays); d.threshold < 1 {
		return d, "Intune renews at the latest when 1 % of the validity is left. Make the renewal window of this profile longer.", nil
	}
	return d, "", nil
}

// intuneSubject puts the device ID in place of the asterisk of the first allowed
// name that takes it. A VERNIMP CA adds a DNS common name as alternative name.
// AD CS gets the request unchanged, so there the common name has to be allowed.
func (p Profile) intuneSubject() string {
	for _, pattern := range p.Names.CommonNames {
		if strings.Count(pattern, "*") == 1 && len(pattern)-1+intuneDeviceLength <= 64 && intunePlain.MatchString(strings.Replace(pattern, "*", "", 1)) {
			return "CN=" + strings.Replace(pattern, "*", intuneDevice, 1)
		}
	}
	if p.Issuer == issuerVernimp {
		for _, name := range p.Names.DNS {
			if domain, ok := strings.CutPrefix(name, "*"); ok && len(domain)+intuneDeviceLength <= 64 {
				return "CN=" + intuneDevice + domain
			}
		}
	}
	return ""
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
	app := Intune{}
	if p.Intune != nil {
		app = *p.Intune
	} else {
		out.AppName = "VERNIMP " + p.Name
	}
	if missing == "" && p.Issuer == issuerADCS {
		out.Verify = fmt.Sprintf("The AD CS template sets the validity, and the script assumes one year. If the template has another one, correct the validity period and the renewal threshold in the SCEP profile before you assign it. This profile renews from %d days before expiry.", p.RenewalDays)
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
		line(2, "Scep = @{")
		line(3, "Name = %s", out.SCEPProfile)
		line(3, "Marker = %s", "[VERNIMP "+p.ID+" SCEP]")
		line(3, "Subject = %s", d.subject)
		line(3, "ValidityDays = %d", d.validityDays)
		line(3, "RenewalThreshold = %d", d.threshold)
		line(3, "KeySize = %s", d.keySize)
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
