package adcs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var directoryNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

type directoryCA struct {
	crt *x509.Certificate
	key *ecdsa.PrivateKey
}

func newDirectoryCA(t *testing.T, name string, parent *directoryCA) directoryCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: directoryNow.Add(-time.Hour), NotAfter: directoryNow.AddDate(5, 0, 0)}
	by, signer := template, key
	if parent != nil {
		by, signer = parent.crt, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, by, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return directoryCA{crt, key}
}

func webTemplate() workerchan.DirectoryTemplate {
	return workerchan.DirectoryTemplate{Name: "Web", DisplayName: "Web Server", Flags: 0x40, NameFlags: 1, KeyUsage: 0xa0, MinKeySize: 256,
		Usages: []string{oidServerAuth}, ValiditySeconds: 730 * 86400, RenewalSeconds: 42 * 86400, Enroll: "yes"}
}

func TestDirectoryJudgesTemplates(t *testing.T) {
	for _, tt := range []struct {
		name     string
		change   func(*workerchan.DirectoryTemplate)
		problem  string
		warning  string
		policies []pki.KeyPolicy
	}{
		{name: "fits", change: func(*workerchan.DirectoryTemplate) {}},
		{name: "name from the directory", change: func(d *workerchan.DirectoryTemplate) { d.NameFlags = -2130706432 }, problem: "Supply in the request"},
		{name: "no server authentication", change: func(d *workerchan.DirectoryTemplate) { d.Usages = []string{} }, problem: "does not include Server Authentication"},
		{name: "any purpose", change: func(d *workerchan.DirectoryTemplate) { d.Usages = append(d.Usages, "2.5.29.37.0") }, problem: "more uses"},
		{name: "client authentication", change: func(d *workerchan.DirectoryTemplate) { d.Usages = append(d.Usages, oidClientAuth) }, warning: "Client Authentication"},
		{name: "agent signature", change: func(d *workerchan.DirectoryTemplate) { d.Signatures = 1 }, problem: "signature of an enrollment agent"},
		{name: "manager approval", change: func(d *workerchan.DirectoryTemplate) { d.EnrollmentFlags = pendAllRequests }, warning: "CA manager"},
		{name: "subordinate CA", change: func(d *workerchan.DirectoryTemplate) { d.Flags |= templateIsCA }, problem: "CA certificates"},
		{name: "certificate signing", change: func(d *workerchan.DirectoryTemplate) { d.KeyUsage = 0x86 }, problem: "CA certificates"},
		{name: "no key usage", change: func(d *workerchan.DirectoryTemplate) { d.KeyUsage = 0 }, problem: "no key usage"},
		{name: "archived key", change: func(d *workerchan.DirectoryTemplate) { d.PrivateKeyFlags = requireKeyArchival }, problem: "copy of the private key"},
		{name: "attested key", change: func(d *workerchan.DirectoryTemplate) { d.PrivateKeyFlags = attestationRequired }, problem: "TPM"},
		{name: "preferred key attestation", change: func(d *workerchan.DirectoryTemplate) { d.PrivateKeyFlags = 0x1000 }, warning: "For SCEP or EST, VERNIMP cannot verify device key attestation"},
		{name: "2048 bits", change: func(d *workerchan.DirectoryTemplate) { d.MinKeySize = 2048 }, warning: "RSA 3072", policies: []pki.KeyPolicy{pki.RSA3072, pki.RSA4096}},
		{name: "P-256 only", change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm = "ECDSA_P256" }, warning: "ECDSA P-256", policies: []pki.KeyPolicy{pki.ECDSAP256}},
		{name: "4096 bits", change: func(d *workerchan.DirectoryTemplate) { d.MinKeySize = 4096 }, warning: "RSA 4096", policies: []pki.KeyPolicy{pki.RSA4096}},
		{name: "P-384 only", change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm, d.MinKeySize = "ECDSA_P384", 384 }, warning: "ECDSA P-384", policies: []pki.KeyPolicy{pki.ECDSAP384}},
		{name: "P-384 too small", change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm, d.MinKeySize = "ECDSA_P384", 512 }, warning: "at least 512 bits", policies: []pki.KeyPolicy{}},
		{name: "P-521", change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm, d.MinKeySize = "ECDSA_P521", 521 }, warning: "ECDSA_P521", policies: []pki.KeyPolicy{}},
		{name: "ECDH", change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm = "ECDH_P256" }, warning: "ECDH_P256", policies: []pki.KeyPolicy{}},
		{name: "may not enroll", change: func(d *workerchan.DirectoryTemplate) { d.Enroll = "no" }, problem: "agent.example.test has no Enroll permission"},
		{name: "permission unknown", change: func(d *workerchan.DirectoryTemplate) { d.Enroll = "unknown" }, warning: "not clear"},
		{name: "unusable name", change: func(d *workerchan.DirectoryTemplate) { d.Name = "Büro" }, problem: "characters"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			template := webTemplate()
			tt.change(&template)
			got := judgeTemplate("agent.example.test", template)
			check := func(what, want string, have []string) {
				if want == "" && len(have) != 0 || want != "" && (len(have) != 1 || !strings.Contains(have[0], want)) {
					t.Errorf("%s: want %q, got %q", what, want, have)
				}
			}
			check("problems", tt.problem, got.Problems)
			check("warnings", tt.warning, got.Warnings)
			if tt.policies != nil && !slices.Equal(tt.policies, got.KeyPolicies) {
				t.Errorf("key types %v, want %v", got.KeyPolicies, tt.policies)
			}
			if got.RenewalDays != 42 || got.ValidityDays != 730 {
				t.Errorf("periods: %+v", got)
			}
		})
	}
}

func TestRootNameCannotSupplyAFingerprint(t *testing.T) {
	fake := strings.Repeat("a", 64)
	for _, name := range []string{"Office (SHA-256 " + fake + ")", "Office\nsha256 " + fake, "Office " + fake, "Office " + strings.Repeat("aa:", 31) + "aa"} {
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: name}, Raw: []byte("public certificate")}
		root := rootIdentity(cert)
		if root.Name != "Office" || root.Fingerprint != pki.Fingerprint(cert) || strings.Count(root.String(), "SHA-256") != 1 || strings.Contains(root.String(), fake) {
			t.Fatalf("ambiguous root identity %s", root)
		}
	}
}

func TestDirectoryFindsTheRootBySignature(t *testing.T) {
	root := newDirectoryCA(t, "Example Root", nil)
	impostor := newDirectoryCA(t, "Example Root", nil)
	issuing := newDirectoryCA(t, "Example Issuing", &root)
	raw := workerchan.DirectoryResult{
		Certificates: [][]byte{issuing.crt.Raw, impostor.crt.Raw, root.crt.Raw, {0x30, 0x03, 0x02, 0x01, 0x01}},
		Authorities: []workerchan.DirectoryCA{
			{Config: `ca.example.test\Example Issuing`, Name: "Example Issuing", Certificates: []int{0}, Templates: []string{"Web", "Old", "NotRead"}},
			{Config: `bad.example.test\Broken`, Name: "Broken", Certificates: []int{3}, Templates: []string{}},
		},
	}
	unfit := webTemplate()
	unfit.Name, unfit.DisplayName, unfit.NameFlags = "Old", "A template", 0
	raw.Templates = []workerchan.DirectoryTemplate{unfit, webTemplate()}
	got := ReadDirectory("agent.example.test", raw, false, directoryNow)
	broken, good := got.Authorities[0], got.Authorities[1]
	if broken.Problem == "" || broken.RootsPEM != "" || len(broken.Roots) != 0 {
		t.Fatalf("a CA without a usable certificate must ask for the root: %+v", broken)
	}
	if len(good.Roots) != 1 || good.Roots[0].Fingerprint != pki.Fingerprint(root.crt) || good.Roots[0].PublicKey != pki.SPKIFingerprint(root.crt) || good.RootsPEM != string(pki.EncodeCertificatesPEM(root.crt)) {
		t.Fatalf("wrong root: %+v", good.Roots)
	}
	if len(good.Templates) != 2 || good.Templates[0].Name != "Web" || good.Templates[1].Name != "Old" {
		t.Fatalf("fitting templates come first and unread ones are left out: %+v", good.Templates)
	}
	if late := ReadDirectory("a", raw, false, directoryNow.AddDate(6, 0, 0)); late.Authorities[1].Problem == "" {
		t.Fatal("an expired root was suggested")
	}

	raw.LocalPairs = []workerchan.DirectoryPair{{CAConfig: `other.example.test\CA`, Template: "Web"}}
	limited := ReadDirectory("agent.example.test", raw, true, directoryNow).Authorities[1].Templates
	if !strings.Contains(strings.Join(limited[0].Problems, " "), "adcs-operations.json on agent.example.test") {
		t.Fatalf("the local file is not named as the limit: %+v", limited[0])
	}
}

func TestTemplateFitForDevices(t *testing.T) {
	client := func(d *workerchan.DirectoryTemplate) { d.Usages = []string{oidClientAuth} }
	for name, tt := range map[string]struct {
		change           func(*workerchan.DirectoryTemplate)
		problem, warning string
		usages           []string
	}{
		"server":                       {change: func(*workerchan.DirectoryTemplate) {}, usages: []string{"server_auth"}},
		"client only":                  {change: client, usages: []string{"client_auth"}},
		"both":                         {change: func(d *workerchan.DirectoryTemplate) { d.Usages = []string{oidServerAuth, oidClientAuth} }, usages: []string{"client_auth", "server_auth"}},
		"every use":                    {change: func(d *workerchan.DirectoryTemplate) { d.Usages = []string{} }, problem: "neither Client Authentication"},
		"smart card sign-in as well":   {change: func(d *workerchan.DirectoryTemplate) { d.Usages = []string{oidClientAuth, "1.3.6.1.4.1.311.20.2.2"} }, problem: "more uses"},
		"name from the directory":      {change: func(d *workerchan.DirectoryTemplate) { d.NameFlags = 0 }, problem: "Supply in the request"},
		"enrollment agent, as in NDES": {change: func(d *workerchan.DirectoryTemplate) { d.Signatures = 1 }, problem: "signature of an enrollment agent"},
		"preferred attestation":        {change: func(d *workerchan.DirectoryTemplate) { d.PrivateKeyFlags = 0x01001000 }, problem: "VERNIMP cannot verify device key attestation"},
		"preferred without policy":     {change: func(d *workerchan.DirectoryTemplate) { d.PrivateKeyFlags = 0x5000 }, usages: []string{"server_auth"}},
		"required without policy":      {change: func(d *workerchan.DirectoryTemplate) { d.PrivateKeyFlags = 0x6000 }, problem: "TPM"},
		"nonrepudiation":               {change: func(d *workerchan.DirectoryTemplate) { d.KeyUsage = 0xe0 }, problem: "more key usages"},
		"certificate signing":          {change: func(d *workerchan.DirectoryTemplate) { d.KeyUsage = 0x86 }, problem: "CA certificates"},
		"3072 bits":                    {change: func(d *workerchan.DirectoryTemplate) { d.MinKeySize = 3072 }, warning: "at least 3072 bits"},
		"8192 bits":                    {change: func(d *workerchan.DirectoryTemplate) { d.MinKeySize = 8192 }, problem: "at least 8192 bits"},
		"P-384":                        {change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm, d.MinKeySize = "ECDSA_P384", 384 }, warning: "Only EST"},
		"P-521":                        {change: func(d *workerchan.DirectoryTemplate) { d.KeyAlgorithm, d.MinKeySize = "ECDSA_P521", 521 }, problem: "ECDSA_P521"},
		"may not enroll":               {change: func(d *workerchan.DirectoryTemplate) { d.Enroll = "no" }, problem: "no Enroll permission"},
		"manager approval":             {change: func(d *workerchan.DirectoryTemplate) { d.EnrollmentFlags = pendAllRequests }, warning: "CA manager"},
	} {
		template := webTemplate()
		template.KeyUsage, template.MinKeySize = 0xa0, 2048
		tt.change(&template)
		got := judgeTemplate("agent.example.test", template).Devices
		for _, note := range []struct {
			want string
			have []string
		}{{tt.problem, got.Problems}, {tt.warning, got.Warnings}} {
			if note.want == "" && len(note.have) != 0 || note.want != "" && (len(note.have) != 1 || !strings.Contains(note.have[0], note.want)) {
				t.Errorf("%s: want %q, got %q", name, note.want, note.have)
			}
		}
		if tt.usages != nil && !slices.Equal(got.ExtendedKeyUsages, tt.usages) {
			t.Errorf("%s: uses %v", name, got.ExtendedKeyUsages)
		}
	}
}

// The file of the agent limits devices separately from servers.
func TestDirectoryShowsTheLocalLimitsForDevices(t *testing.T) {
	raw := workerchan.DirectoryResult{Templates: []workerchan.DirectoryTemplate{webTemplate()},
		Authorities: []workerchan.DirectoryCA{{Config: `ca.example.test\CA`, Name: "CA", Templates: []string{"Web"}}}}
	for _, tt := range []struct {
		pairs           []workerchan.DirectoryPair
		server, devices int
	}{
		{nil, 1, 1},
		{[]workerchan.DirectoryPair{{CAConfig: `ca.example.test\CA`, Template: "Web"}}, 0, 1},
		{[]workerchan.DirectoryPair{{CAConfig: `ca.example.test\CA`, Template: "Web", Devices: true}}, 0, 0},
	} {
		raw.LocalPairs = tt.pairs
		got := ReadDirectory("agent.example.test", raw, true, directoryNow).Authorities[0].Templates[0]
		if len(got.Problems) != tt.server || len(got.Devices.Problems) != tt.devices {
			t.Errorf("%v: server %v, devices %v", tt.pairs, got.Problems, got.Devices.Problems)
		}
	}
}
