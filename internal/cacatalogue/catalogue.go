// Package cacatalogue is the table of ACME certificate authorities the console
// offers. It is data: nothing else in the server knows a CA by name, and a new
// CA is a new row here.
//
// A row fills in what an operator would otherwise have to look up, and says
// whether the CA asks for External Account Binding (EAB). Known issuers also
// supply identifiers for CAA checks. A row never sets the profile environment.
// The server derives that from the directory URL (see authz.Environments), and the
// environment of a row is only a hint for the person choosing.
package cacatalogue

import (
	"net/url"
	"path"
	"slices"
	"strings"
)

// Whether a CA asks for External Account Binding.
const (
	EABRequired = "required"
	EABOptional = "optional"
	EABNone     = "none"
)

// Entry is one CA, or one directory of a CA.
type Entry struct {
	ID, Name string
	// DirectoryURL is empty where the CA gives each account its own, or where
	// the operator runs the CA: the operator enters it.
	DirectoryURL string
	EAB          string
	// Environment is "production", "staging" or "" for a CA of the operator's.
	Environment string
	// DocsURL is the vendor's page the row was checked against.
	DocsURL string
	// EABHelp says where the EAB key ID and HMAC key come from.
	EABHelp string
	Notes   string
	// CAAIssuers names the TLS issuer identifiers accepted by this CA. An
	// empty list means the pre-flight cannot determine authorization.
	CAAIssuers []string
	// CAAExempt marks private issuance services outside public trust.
	CAAExempt bool
	// Limits are the numbers the CA publishes, nil where it publishes none.
	Limits *Limits
}

// Limits say how many certificates a CA issues in a short time. They do not
// count for a renewal that names the certificate it replaces (RFC 9773).
type Limits struct {
	// Orders is for one account, Domain for one registered domain or IP address,
	// Exact for one set of names.
	Orders Allowance `json:"orders"`
	Domain Allowance `json:"domain"`
	Exact  Allowance `json:"exact"`
}

// Allowance is AtOnce, and then one more after every Seconds.
type Allowance struct {
	AtOnce  int `json:"atOnce"`
	Seconds int `json:"seconds"`
}

// Catalogue is a set of rows.
type Catalogue []Entry

// internalIssuance supplies the policy for CA profiles served by the private
// issuer registry. They do not have an ACME directory and are not ACME choices.
var internalIssuance = Entry{ID: "internal", Name: "Internal certificate authority", CAAExempt: true}

// CAAEntry uses the directory first so a different catalogue selection cannot
// override the checked policy of a known endpoint. A saved non-ACME profile has
// no directory, while an unsaved plan can have no selected profile at all.
func (c Catalogue) CAAEntry(id, directory string, selected bool) Entry {
	if row, ok := c.ByDirectory(directory); ok {
		return row
	}
	if row, ok := c.ByID(id); ok {
		return row
	}
	if selected && directory == "" {
		return internalIssuance
	}
	return Entry{}
}

// rows are checked against the vendors' documentation (December 2026). A CA
// that could not be checked is left out; the last row takes any ACME CA.
var rows = Catalogue{
	{
		ID: "letsencrypt", Name: "Let's Encrypt", DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
		CAAIssuers: []string{"letsencrypt.org"},
		EAB:        EABNone, Environment: "production", DocsURL: "https://letsencrypt.org/getting-started/",
		Notes: "Certificates are valid for 90 days by default. Limits include 5 certificates for the same set of names and 50 per registered domain in 7 days. Tested with DNS-01 for a domain and its wildcard.",
		// https://letsencrypt.org/docs/rate-limits/, as of 5 August 2026.
		Limits: &Limits{Orders: Allowance{AtOnce: 300, Seconds: 36}, Domain: Allowance{AtOnce: 50, Seconds: 202 * 60},
			Exact: Allowance{AtOnce: 5, Seconds: 34 * 3600}},
	},
	{
		ID: "letsencrypt-staging", Name: "Let's Encrypt (staging)", DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		CAAIssuers: []string{"letsencrypt.org"},
		EAB:        EABNone, Environment: "staging", DocsURL: "https://letsencrypt.org/docs/staging-environment/",
		Notes: "For testing: browsers do not trust its certificates. Lab tested for issuance and forced renewal.",
	},
	{
		ID: "zerossl", Name: "ZeroSSL", DirectoryURL: "https://acme.zerossl.com/v2/DV90",
		CAAIssuers: []string{"sectigo.com"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://zerossl.com/documentation/acme/",
		EABHelp: "Generate EAB credentials for ACME in the Developer section of the ZeroSSL dashboard, and keep them: the dashboard does not show them again.",
	},
	{
		ID: "google", Name: "Google Trust Services", DirectoryURL: "https://dv.acme-v02.api.pki.goog/directory",
		CAAIssuers: []string{"pki.goog"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://docs.cloud.google.com/certificate-manager/docs/public-ca-tutorial",
		EABHelp: "Run \"gcloud publicca external-account-keys create\": keyId is the key ID, b64MacKey the HMAC key.",
		Notes:   "A key registers one account and expires if it is not used within 7 days.",
	},
	{
		ID: "google-staging", Name: "Google Trust Services (staging)", DirectoryURL: "https://dv.acme-v02.test-api.pki.goog/directory",
		CAAIssuers: []string{"pki.goog"},
		EAB:        EABRequired, Environment: "staging", DocsURL: "https://docs.cloud.google.com/certificate-manager/docs/public-ca-tutorial",
		EABHelp: "Point gcloud at the preproduction API (\"gcloud config set api_endpoint_overrides/publicca https://preprod-publicca.googleapis.com/\"), then run \"gcloud publicca external-account-keys create\": keyId is the key ID, b64MacKey the HMAC key.",
		Notes:   "A key registers one account and expires if it is not used within 7 days.",
	},
	{
		ID: "sslcom-rsa", Name: "SSL.com (RSA)", DirectoryURL: "https://acme.ssl.com/sslcom-dv-rsa",
		CAAIssuers: []string{"ssl.com"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://www.ssl.com/guide/ssl-tls-certificate-issuance-and-revocation-with-acme/",
		EABHelp: "In your SSL.com account open \"developers and integration\", \"api credentials\": the Account Key is the key ID, the HMAC Key the HMAC key.",
		Notes:   "For certificates with RSA keys.",
	},
	{
		ID: "sslcom-ecc", Name: "SSL.com (ECC)", DirectoryURL: "https://acme.ssl.com/sslcom-dv-ecc",
		CAAIssuers: []string{"ssl.com"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://www.ssl.com/guide/ssl-tls-certificate-issuance-and-revocation-with-acme/",
		EABHelp: "In your SSL.com account open \"developers and integration\", \"api credentials\": the Account Key is the key ID, the HMAC Key the HMAC key.",
		Notes:   "For certificates with ECDSA keys.",
	},
	{
		ID: "certum", Name: "Certum", DirectoryURL: "https://acme.certum.pl/directory",
		CAAIssuers: []string{"certum.pl", "certum.eu"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://support.certum.eu/en/how-to-use-certbot-ssl-acme/",
		EABHelp: "Enable ACME on the Certum product. Copy its kid and hmac values and use the Certum account email for Contact email.",
		Notes:   "Declare each name in Certum first. Renewal cannot extend past the product end date. Arrange a new product and CA profile before then.",
	},
	{
		ID: "sectigo", Name: "Sectigo", EAB: EABRequired, Environment: "production",
		CAAIssuers: []string{"sectigo.com", "usertrust.com", "trust-provider.com", "comodo.com", "comodoca.com", "entrust.net", "affirmtrust.com"},
		DocsURL:    "https://www.sectigo.com/knowledge-base/detail/set-up-automated-certificates-for-your-sectigo-ssl-tls-certificate",
		EABHelp:    "Your Sectigo account shows the ACME directory URL, the EAB key ID and the HMAC key together. Copy all three from there.",
	},
	{
		ID: "digicert", Name: "DigiCert", EAB: EABRequired, Environment: "production",
		CAAIssuers: []string{"digicert.com"},
		DocsURL:    "https://docs.digicert.com/en/certcentral/automate-certificate-lifecycle/set-up-managed-automation/set-up-acme-in-certcentral/create-and-manage-acme-credentials.html",
		EABHelp:    "In CertCentral open \"Automation\", \"ACME Directory URLs\" and add one. It shows the directory URL, the key ID and the HMAC key once.",
		Notes:      "Each set of credentials is for one certificate product.",
	},
	{
		// The automation profile selects the actual issuing CA. Do not copy
		// CertCentral's CAA identifier to every account on this directory.
		ID: "digicert-tlm", Name: "DigiCert Trust Lifecycle Manager (hosted)", DirectoryURL: "https://one.digicert.com/mpki/api/v1/acme/v2/directory",
		EAB: EABRequired, Environment: "production",
		DocsURL: "https://docs.digicert.com/en/trust-lifecycle-manager/automate-management-of-certificates/acme-automation-service/troubleshoot-acme.html",
		EABHelp: "Copy the EAB key ID and HMAC key from the ACME automation profile in DigiCert ONE.",
		Notes:   "Check the profile’s issuing CA and DNS-01 policy. For a CertCentral directory, choose DigiCert. For other directories, choose Another ACME CA.",
	},
	{
		ID: "aws-acm", Name: "AWS Certificate Manager (prevalidated domains)", EAB: EABRequired, Environment: "production",
		CAAIssuers: []string{"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"},
		DocsURL:    "https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-issuance.html",
		EABHelp:    "Copy the endpoint’s directory URL, EAB key ID and MAC key from ACM. Never enter AWS access keys.",
		Notes:      "Validate each domain in ACM first and keep its CNAME in DNS. Choose an ECDSA key allowed by the endpoint. When defining the certificate, select Use only names already validated by the CA.",
	},
	{
		ID: "cyberark", Name: "CyberArk Certificate Manager SaaS", EAB: EABRequired, Environment: "production",
		DocsURL: "https://docs.venafi.cloud/vaas/configurations/configure-acme-server-connection/",
		EABHelp: "Copy the directory URL, EAB key ID and HMAC key from the same ACMEv2 server in Certificate Manager.",
		Notes:   "Check the application, request policy and DNS-01 support. CyberArk sends orders directly to the CA. VERNIMP still requires production approval.",
	},
	{
		ID: "securitls", Name: "SecuriTLS", EAB: EABRequired, Environment: "production",
		DocsURL: "https://www.securitls.com/docs/acme",
		EABHelp: "Open the issuing CA in SecuriTLS. Under ACME, choose Generate credentials and copy the directory URL, key ID and HMAC key together.",
		Notes:   "Check the names allowed by the credential. For both example.com and *.example.com, include the base name separately. Confirm DNS-01 visibility from the validation location.",
	},
	{
		ID: "globalsign-atlas-emea", Name: "GlobalSign Atlas (EMEA)", DirectoryURL: "https://emea.acme.atlas.globalsign.com/directory",
		CAAIssuers: []string{"globalsign.com"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://docs.globalsign.com/solutions/services/clm/acme/getting-started",
		EABHelp: "In Atlas → API Credentials, choose Request an ACME MAC. The Atlas API key (Key ID) will be visible on the profile. Enter the MAC as the HMAC key. Never enter the API secret.",
		Notes:   "Choose the TLS service for the requested names. OV and EV require an identity profile in Atlas. DNS-01 supports wildcard requests.",
	},
	{
		ID: "harica-flexible", Name: "HARICA Flexible ACME", DirectoryURL: "https://acme-v02.harica.gr/acme/directory",
		CAAIssuers: []string{"harica.gr"},
		EAB:        EABRequired, Environment: "production", DocsURL: "https://www.harica.gr/en/harica-flexible-acme/",
		EABHelp: "Ask your CertManager enterprise administrator for the EAB key ID and HMAC key from the endpoint’s Details tab.",
		Notes:   "Choose the TLS validation level in CertManager and allow the requested names under Domains. Names without current validation need a DNS-01 challenge.",
	},
	{
		ID: "appviewx", Name: "AppViewX ACME Server", EAB: EABOptional,
		DocsURL: "https://docs.appviewx.com/2026.3.0/oxy_ex/P1_ACME_configuring.html",
		EABHelp: "Copy the ACME server endpoint from AppViewX. If EAB is enabled, use the HS256 Key Identifier and MAC Value. For dynamic credentials, use the recipient’s email.",
		Notes:   "Choose DNS with Default challenge validation so VERNIMP can publish the TXT record. Check that the selected CA accepts your certificate key type.",
	},
	{
		ID: "keyfactor-acme", Name: "Keyfactor Command ACME", EAB: EABRequired,
		DocsURL: "https://software.keyfactor.com/Guides/ACME/Current/Content/ACME/GetanAccount.htm",
		EABHelp: "Use the configured Keyfactor ACME server URL. Enter the key from KeyManagement as the EAB key ID and the secret as the HMAC key.",
		Notes:   "Ask for DNS01Validator and explicit host names in Keyfactor. Check whether the certificate template allows ECDSA or requires RSA.",
	},
	{
		ID: "swisssign-horizon", Name: "SwissSign CLM (Evertrust Horizon)", EAB: EABOptional,
		DocsURL: "https://docs.swisssign.com/clm/reference/protocols/acme",
		EABHelp: "Use the profile URL ending in /acme/{profile-name}/directory. If EAB is required, ask for a valid HS256 MAC Key ID and MAC Key.",
		Notes:   "Choose an ACME profile with DNS-01. ACME External supports only HTTP-01. Check the profile’s allowed key types and renewal period.",
	},
	{
		ID: "step-ca", Name: "Smallstep step-ca", EAB: EABOptional,
		DocsURL: "https://smallstep.com/docs/step-ca/provisioners/",
		EABHelp: "Ask the CA administrator for the directory ending in /acme/{provisioner}/directory. Leave both EAB fields empty unless the service requires a binding.",
		Notes:   "Choose an ACME provisioner with DNS-01 enabled. For a private address outside the lab, list this directory under Settings > Server settings > Certificate authorities. Lab tested with step-ca 0.30.2 for issuance, recovery and renewal.",
	},
	{
		ID: "vault-pki", Name: "HashiCorp Vault PKI", EAB: EABOptional,
		DocsURL: "https://developer.hashicorp.com/vault/docs/secrets/pki/acme",
		EABHelp: "Use the full ACME directory URL for the role. If EAB is required, ask for a key ID and HMAC key issued for this exact directory. Never enter a Vault token.",
		Notes:   "Choose a role that permits the TLS names. Vault must see the DNS-01 records. For a private address outside the lab, list this directory under Settings > Server settings > Certificate authorities.",
	},
	{
		ID: "openbao-pki", Name: "OpenBao PKI", EAB: EABOptional,
		DocsURL: "https://openbao.org/docs/secrets/pki/troubleshooting-acme/",
		EABHelp: "Ask for the ACME directory URL of the issuing role. If EAB is required, use a key ID and HMAC key issued for that exact directory. Never enter an OpenBao token.",
		Notes:   "Confirm that the role permits the requested names and that OpenBao can resolve the DNS-01 records. Lab tested with OpenBao 2.7.3 for issuance, recovery and renewal.",
	},
	{
		ID: "ejbca", Name: "EJBCA Enterprise", EAB: EABOptional,
		DocsURL: "https://docs.keyfactor.com/ejbca/latest/acme",
		EABHelp: "Use the directory ending in /ejbca/acme/{alias}/directory. If the alias requires EAB, ask for its symmetric HS256 key ID and HMAC key.",
		Notes:   "Choose a TLS alias with DNS-01 that accepts connections without a client certificate. For a private address outside the lab, list this directory under Settings > Server settings > Certificate authorities.",
	},
	{
		ID: "caddy", Name: "Caddy ACME server", EAB: EABNone,
		DocsURL: "https://caddyserver.com/docs/caddyfile/directives/acme_server",
		Notes:   "Use a Caddy CA with DNS-01 and no EAB requirement. The default directory path is /acme/local/directory. Certificates last only 12 hours by default. Lab tested with Caddy 2.11.9 for issuance and automatic renewal.",
	},
	{
		ID: "redhat-idm", Name: "Red Hat Identity Management (IdM)", EAB: EABNone,
		DocsURL: "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_certificates_in_idm/deploying-and-managing-the-acme-service-in-idm",
		Notes:   "Use an enabled IdM directory with DNS-01 and no EAB requirement. A private directory must resolve to one approved IP. Check for multiple addresses on ipa-ca first.",
	},
	{
		ID: "other", Name: "Other ACME CA (RFC 8555)", EAB: EABOptional,
		DocsURL: "https://www.rfc-editor.org/rfc/rfc8555",
		EABHelp: "Ask whoever runs the CA whether it requires External Account Binding, and for the key ID and HMAC key.",
		Notes:   "Use an HTTPS directory that supports DNS-01. For private trust, add the HTTPS and issuing roots under Advanced.",
	},
}

// Default is the built-in catalogue.
func Default() Catalogue {
	out := slices.Clone(rows)
	for i := range out {
		out[i].CAAIssuers = slices.Clone(out[i].CAAIssuers)
	}
	return out
}

// ByID finds a row.
func (c Catalogue) ByID(id string) (Entry, bool) {
	i := slices.IndexFunc(c, func(e Entry) bool { return e.ID == id })
	if i < 0 {
		return Entry{}, false
	}
	return c[i], true
}

// ByDirectory finds the row of a directory URL, however its host is written.
func (c Catalogue) ByDirectory(directoryURL string) (Entry, bool) {
	want := normal(directoryURL)
	// Other spellings of a path lead to the same directory: %64irectory,
	// //directory or /./directory.
	if u, err := url.Parse(want); err == nil && want != "" {
		u.Path, u.RawPath = path.Clean("/"+u.Path), ""
		want = normal(u.String())
	}
	i := slices.IndexFunc(c, func(e Entry) bool { return e.DirectoryURL != "" && normal(e.DirectoryURL) == want })
	if i < 0 || want == "" {
		return Entry{}, false
	}
	return c[i], true
}

// Requiring returns the row that makes EAB mandatory for a profile with this
// catalogue id and directory URL, if one does. The URL counts whatever the id
// says: choosing "other" and pasting a known address does not switch the
// requirement off.
func (c Catalogue) Requiring(id, directoryURL string) (Entry, bool) {
	if e, ok := c.ByDirectory(directoryURL); ok && e.EAB == EABRequired {
		return e, true
	}
	if e, ok := c.ByID(id); ok && e.EAB == EABRequired {
		return e, true
	}
	return Entry{}, false
}

// SameDirectory says whether two directory URLs name the same endpoint.
func SameDirectory(a, b string) bool { return normal(a) != "" && normal(a) == normal(b) }

// normal is a directory URL as it is compared: the scheme and host in lower
// case, without the default port, a trailing dot or a trailing slash.
func normal(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 address, kept apart from the port
	}
	if p := u.Port(); p != "" && p != "443" {
		host += ":" + p
	}
	return strings.ToLower(u.Scheme) + "://" + host + strings.TrimSuffix(u.EscapedPath(), "/") + query(u)
}

func query(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	return "?" + u.RawQuery
}
