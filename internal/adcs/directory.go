package adcs

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Bits of the certificate template attributes, from [MS-CRTD]:
// 2.28 msPKI-Certificate-Name-Flag, 2.26 msPKI-Enrollment-Flag,
// 2.27 msPKI-Private-Key-Flag and 2.4 flags.
const (
	nameSuppliedInRequest = 0x00000001
	pendAllRequests       = 0x00000002
	requireKeyArchival    = 0x00000001
	attestationRequired   = 0x00002000
	templateIsCA          = 0x00000080
	templateIsCrossCA     = 0x00000800
)

// The first byte of pKIKeyUsage is the first byte of the key usage bit string.
const (
	usageKeyOfTLS    = 0x80 | 0x20 | 0x08 // digitalSignature, keyEncipherment, keyAgreement
	usageKeyExchange = 0x20 | 0x08        // keyEncipherment, keyAgreement
	usageCASigning   = 0x04 | 0x02        // keyCertSign, cRLSign
)

const (
	oidServerAuth = "1.3.6.1.5.5.7.3.1"
	oidClientAuth = "1.3.6.1.5.5.7.3.2"
)

// Directory is what one agent found, judged for this server.
type Directory struct {
	Authorities []DirectoryAuthority `json:"authorities"`
	// Truncated means that the directory holds more than the agent reports.
	Truncated bool `json:"truncated"`
}

type DirectoryAuthority struct {
	Config string `json:"config"`
	Name   string `json:"name"`
	// RootsPEM are the self-signed certificates above this CA.
	RootsPEM string          `json:"rootsPem,omitempty"`
	Roots    []DirectoryRoot `json:"roots"`
	// Environment is the one these roots belong to on this server. A profile of
	// the CA needs this environment or production.
	Environment string `json:"environment,omitempty"`
	// Problem says why the root certificate has to be entered.
	Problem   string              `json:"problem,omitempty"`
	Templates []DirectoryTemplate `json:"templates"`
}

type DirectoryRoot struct {
	Subject     string `json:"subject"`
	Fingerprint string `json:"fingerprint"`
	// PublicKey is the SHA-256 of the public key: the value that lists a root as a lab or staging root of this server.
	PublicKey string    `json:"publicKey"`
	NotAfter  time.Time `json:"notAfter"`
}

type DirectoryTemplate struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	// Problems keep the template from being chosen. Warnings do not.
	Problems     []string `json:"problems"`
	Warnings     []string `json:"warnings"`
	ClientAuth   bool     `json:"clientAuth"`
	ValidityDays int64    `json:"validityDays"`
	// RenewalDays is the renewal period of the template, 0 if it has none.
	RenewalDays int64 `json:"renewalDays"`
	MinKeySize  int64 `json:"minKeySize"`
	// KeyPolicies are the key types of this server that the template accepts.
	KeyPolicies []pki.KeyPolicy `json:"keyPolicies"`
	Enroll      string          `json:"enroll"`
	Devices     DeviceTemplate  `json:"devices"`
}

// DeviceTemplate judges the same template for SCEP and EST devices, which bring
// their own key and may need client authentication only.
type DeviceTemplate struct {
	Problems []string `json:"problems"`
	Warnings []string `json:"warnings"`
	// What the template puts into a certificate, in the words of a profile.
	ExtendedKeyUsages []string `json:"extendedKeyUsages"`
	KeyUsages         []string `json:"keyUsages"`
}

// notes collects why a template does not fit, and what else to know about it.
type notes struct{ problems, warnings []string }

func (n *notes) problem(text string, args ...any) {
	n.problems = append(n.problems, fmt.Sprintf(text, args...))
}
func (n *notes) warn(text string, args ...any) {
	n.warnings = append(n.warnings, fmt.Sprintf(text, args...))
}

// ReadDirectory interprets the report of the agent with this name.
func ReadDirectory(agent string, raw workerchan.DirectoryResult, localFile bool, now time.Time) Directory {
	out := Directory{Authorities: []DirectoryAuthority{}, Truncated: raw.Truncated}
	pool := make([]*x509.Certificate, len(raw.Certificates))
	for i, der := range raw.Certificates {
		if crt, err := x509.ParseCertificate(der); err == nil && crt.IsCA {
			pool[i] = crt
		}
	}
	templates := map[string]workerchan.DirectoryTemplate{}
	for _, t := range raw.Templates {
		templates[t.Name] = t
	}
	for _, ca := range raw.Authorities {
		view := DirectoryAuthority{Config: ca.Config, Name: ca.Name, Roots: []DirectoryRoot{}, Templates: []DirectoryTemplate{}}
		roots := rootsOf(ca.Certificates, pool, now)
		for _, root := range roots {
			view.Roots = append(view.Roots, DirectoryRoot{Subject: root.Subject.String(), Fingerprint: pki.Fingerprint(root), PublicKey: pki.SPKIFingerprint(root), NotAfter: root.NotAfter.UTC()})
		}
		if len(roots) == 0 {
			view.Problem = "Active Directory does not contain the root certificate of this CA. Paste it below."
		} else {
			view.RootsPEM = string(pki.EncodeCertificatesPEM(roots...))
		}
		for _, name := range ca.Templates {
			if t, ok := templates[name]; ok {
				judged := judgeTemplate(agent, t)
				if localFile {
					pair := slices.IndexFunc(raw.LocalPairs, func(p workerchan.DirectoryPair) bool { return p.CAConfig == ca.Config && p.Template == name })
					if pair < 0 {
						missing := fmt.Sprintf("The file adcs-operations.json on %s does not list this CA with this template.", agent)
						judged.Problems, judged.Devices.Problems = append(judged.Problems, missing), append(judged.Devices.Problems, missing)
					} else if !raw.LocalPairs[pair].Devices {
						judged.Devices.Problems = append(judged.Devices.Problems, fmt.Sprintf("The file adcs-operations.json on %s has no limits for devices for this template.", agent))
					}
				}
				view.Templates = append(view.Templates, judged)
			}
		}
		slices.SortFunc(view.Templates, func(a, b DirectoryTemplate) int {
			if fit := len(a.Problems) == 0; fit != (len(b.Problems) == 0) {
				if fit {
					return -1
				}
				return 1
			}
			return strings.Compare(strings.ToLower(a.DisplayName)+"\x00"+a.Name, strings.ToLower(b.DisplayName)+"\x00"+b.Name)
		})
		out.Authorities = append(out.Authorities, view)
	}
	slices.SortFunc(out.Authorities, func(a, b DirectoryAuthority) int {
		return strings.Compare(strings.ToLower(a.Name)+"\x00"+a.Config, strings.ToLower(b.Name)+"\x00"+b.Config)
	})
	return out
}

func judgeTemplate(agent string, t workerchan.DirectoryTemplate) DirectoryTemplate {
	out := DirectoryTemplate{Name: t.Name, DisplayName: t.DisplayName, KeyPolicies: []pki.KeyPolicy{},
		ValidityDays: t.ValiditySeconds / 86400, MinKeySize: t.MinKeySize, Enroll: t.Enroll, Devices: judgeForDevices(agent, t)}
	if days := t.RenewalSeconds / 86400; days <= 3650 {
		out.RenewalDays = days
	}
	n := notes{problems: []string{}, warnings: []string{}}
	n.names(t)
	if !slices.Contains(t.Usages, oidServerAuth) {
		n.problem("It does not include Server Authentication.")
	}
	n.request(t)
	for _, policy := range pki.StandardLeafKeyPolicies() {
		if acceptsKey(t, policy) {
			out.KeyPolicies = append(out.KeyPolicies, policy)
		}
	}
	switch {
	case len(out.KeyPolicies) == 0 && t.KeyAlgorithm != "":
		n.problem("It needs a %s key with at least %d bits. VERNIMP creates RSA 3072 and ECDSA P-256 keys.", t.KeyAlgorithm, t.MinKeySize)
	case len(out.KeyPolicies) == 0:
		n.problem("It needs a key with at least %d bits. VERNIMP creates RSA 3072 and ECDSA P-256 keys.", t.MinKeySize)
	case !slices.Contains(out.KeyPolicies, pki.ECDSAP256):
		n.warn("Certificates need the key type RSA 3072.")
	case !slices.Contains(out.KeyPolicies, pki.RSA3072):
		n.warn("Certificates need the key type ECDSA P-256.")
	}
	n.permission(agent, t)
	if out.ClientAuth = slices.Contains(t.Usages, oidClientAuth); out.ClientAuth {
		n.warn("It adds Client Authentication. The profile has to allow this.")
	}
	out.Problems, out.Warnings = n.problems, n.warnings
	return out
}

// judgeForDevices expects what a SCEP or EST profile can allow: signature and
// key exchange, and one or both of the two authentication uses.
func judgeForDevices(agent string, t workerchan.DirectoryTemplate) DeviceTemplate {
	out := DeviceTemplate{ExtendedKeyUsages: []string{}, KeyUsages: []string{"digital_signature"}}
	n := notes{problems: []string{}, warnings: []string{}}
	n.names(t)
	if t.KeyUsage&^(usageKeyOfTLS|usageCASigning) != 0 {
		n.problem("It sets more key usages than digital signature and key encipherment.")
	}
	if t.KeyUsage&usageKeyExchange != 0 {
		out.KeyUsages = append(out.KeyUsages, "key_encipherment")
	}
	for oid, name := range map[string]string{oidClientAuth: "client_auth", oidServerAuth: "server_auth"} {
		if slices.Contains(t.Usages, oid) {
			out.ExtendedKeyUsages = append(out.ExtendedKeyUsages, name)
		}
	}
	if slices.Sort(out.ExtendedKeyUsages); len(out.ExtendedKeyUsages) == 0 {
		n.problem("It includes neither Client Authentication nor Server Authentication.")
	}
	n.request(t)
	algorithm := strings.ToUpper(t.KeyAlgorithm)
	switch {
	case (algorithm == "" || algorithm == "RSA") && t.MinKeySize <= 4096:
		if t.MinKeySize > 2048 {
			n.warn("Devices need an RSA key with at least %d bits.", t.MinKeySize)
		}
	case algorithm == "ECDSA_P256", algorithm == "ECDSA_P384":
		n.warn("It needs an ECDSA key. Only EST devices can use it.")
	case algorithm != "":
		n.problem("It needs a %s key with at least %d bits. Devices use RSA keys of up to 4096 bits, and with EST also ECDSA P-256 and P-384 keys.", t.KeyAlgorithm, t.MinKeySize)
	default:
		n.problem("It needs a key with at least %d bits. Devices use RSA keys of up to 4096 bits.", t.MinKeySize)
	}
	n.permission(agent, t)
	out.Problems, out.Warnings = n.problems, n.warnings
	return out
}

// names checks what the template issues and where the names come from.
func (n *notes) names(t workerchan.DirectoryTemplate) {
	if !workerchan.ValidEnrollmentPair(`ca\CA`, t.Name) {
		n.problem("Its name contains characters that VERNIMP does not accept.")
	}
	if t.Flags&(templateIsCA|templateIsCrossCA) != 0 || t.KeyUsage&usageCASigning != 0 {
		n.problem("It issues CA certificates.")
	} else if t.KeyUsage&usageKeyOfTLS == 0 {
		n.problem("It sets no key usage for TLS.")
	}
	if t.NameFlags&nameSuppliedInRequest == 0 {
		n.problem("It takes the name from Active Directory. VERNIMP needs “Supply in the request”.")
	}
}

// request checks what else the CA wants from a request.
func (n *notes) request(t workerchan.DirectoryTemplate) {
	if slices.ContainsFunc(t.Usages, func(oid string) bool { return oid != oidServerAuth && oid != oidClientAuth }) {
		n.problem("It allows more uses than Server Authentication and Client Authentication.")
	}
	if t.Signatures > 0 {
		n.problem("Requests need the signature of an enrollment agent.")
	}
	if t.PrivateKeyFlags&requireKeyArchival != 0 {
		n.problem("It requires the CA to keep a copy of the private key.")
	}
	if t.PrivateKeyFlags&attestationRequired != 0 {
		n.problem("It requires a key that is bound to a TPM.")
	}
}

func (n *notes) permission(agent string, t workerchan.DirectoryTemplate) {
	switch t.Enroll {
	case "no":
		n.problem("The computer account of %s has no Enroll permission.", agent)
	case "unknown":
		n.warn("It is not clear whether the computer account of %s has the Enroll permission.", agent)
	}
	if t.EnrollmentFlags&pendAllRequests != 0 {
		n.warn("A CA manager has to approve each request, renewals included.")
	}
}

// acceptsKey follows the check of the CA: the public key has at least the
// minimum size of the template ([MS-WCCE] 3.2.2.6.2.1.4.5.2), and it is of the
// algorithm in msPKI-RA-Application-Policies if the template names one.
func acceptsKey(t workerchan.DirectoryTemplate, policy pki.KeyPolicy) bool {
	algorithm := strings.ToUpper(t.KeyAlgorithm)
	switch policy {
	case pki.RSA3072:
		return t.MinKeySize <= 3072 && (algorithm == "" || algorithm == "RSA")
	case pki.ECDSAP256:
		return t.MinKeySize <= 256 && (algorithm == "" || algorithm == "ECDSA_P256")
	}
	return false
}

// rootsOf follows the certificates of a CA to self-signed roots. Every step is
// checked by signature: the names in the directory prove nothing.
func rootsOf(certificates []int, pool []*x509.Certificate, now time.Time) []*x509.Certificate {
	var roots []*x509.Certificate
	seen := map[*x509.Certificate]bool{}
	var follow func(crt *x509.Certificate, depth int)
	follow = func(crt *x509.Certificate, depth int) {
		if crt == nil || seen[crt] || depth > 5 || now.Before(crt.NotBefore) || !now.Before(crt.NotAfter) {
			return
		}
		seen[crt] = true
		if bytes.Equal(crt.RawIssuer, crt.RawSubject) && crt.CheckSignatureFrom(crt) == nil {
			if len(roots) < 8 && !slices.ContainsFunc(roots, func(r *x509.Certificate) bool { return bytes.Equal(r.Raw, crt.Raw) }) {
				roots = append(roots, crt)
			}
			return
		}
		for _, parent := range pool {
			if parent != nil && bytes.Equal(parent.RawSubject, crt.RawIssuer) && crt.CheckSignatureFrom(parent) == nil {
				follow(parent, depth+1)
			}
		}
	}
	for _, i := range certificates {
		follow(pool[i], 0)
	}
	return roots
}
