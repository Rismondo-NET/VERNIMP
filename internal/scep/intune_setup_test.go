package scep

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

func TestIntuneProfileWaitsForItsConnection(t *testing.T) {
	t.Parallel()
	w, service, _ := managed(t, 0)
	settings := func(app *Intune) func(*ProfileInput) {
		return func(in *ProfileInput) { in.Intune = app }
	}
	for name, app := range map[string]*Intune{"tenant only": {TenantID: intunedouble.Tenant}, "client only": {ClientID: intunedouble.Client}, "no ID": {TenantID: "contoso", ClientID: "app"}} {
		in := ProfileInput{Name: name, CAID: w.ca, Settings: Settings{Authorization: AuthIntune, Names: Names{DNS: []string{"*.example.test"}}, Intune: app}}
		if _, _, err := w.s.CreateProfile(w.ctx, "admin", in); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "leave both empty") {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, _ := w.profile("Notebooks", AuthIntune, settings(&Intune{TenantID: " ", ClientID: ""}))
	if p.Status != "connect_needed" || p.Intune != nil || p.IntuneCertificate == nil {
		t.Fatalf("profile = %+v", p)
	}
	list, err := w.s.Profiles(w.ctx)
	w.ok(err)
	if i := slices.IndexFunc(list, func(l Profile) bool { return l.ID == p.ID }); list[i].Status != "connect_needed" {
		t.Fatalf("list = %+v", list[i])
	}
	if _, err := w.s.CheckIntune(w.ctx, "admin", p.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("check = %v", err)
	}
	service.Issue("early", "early.example.test")
	d := w.device(p, 1, "early", "early.example.test")
	d.refusedForNow(causeIntuneConnect)
	if service.Calls(validated) != 0 || w.count("SELECT count(*) FROM versions") != 0 {
		t.Fatal("a profile without IDs asked Intune or issued a certificate")
	}
	requests, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if len(requests) != 1 || !strings.Contains(requests[0].Message, "The connection of this profile to Intune was missing") {
		t.Fatalf("history = %+v", requests)
	}

	// Saving the two IDs is all it takes, and the device just asks again. What
	// somebody changed while the script ran stays, also that the profile is off.
	service.Register(p.IntuneCertificate.PEM)
	off, on := false, true
	in := ProfileInput{Name: "Laptops", CAID: p.CAID, Enabled: &off, Settings: p.Settings}
	in.MaxPerHour = 7
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	app := Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	for _, wrong := range []Intune{{}, {TenantID: app.TenantID}} {
		if _, err := w.s.ConnectIntune(w.ctx, "admin", p.ID, wrong); !errors.Is(err, ErrInput) {
			t.Fatalf("connected with %+v: %v", wrong, err)
		}
	}
	next, err := w.s.ConnectIntune(w.ctx, "admin", p.ID, app)
	w.ok(err)
	if next.Status != "disabled" || next.Name != "Laptops" || next.MaxPerHour != 7 || *next.Intune != app {
		t.Fatalf("connected = %+v", next)
	}
	// A stop stays, because saving the IDs says nothing about its cause.
	if _, err := w.s.db().ExecContext(w.ctx, "UPDATE scep_profiles SET stopped_ms=1 WHERE id=?", p.ID); err != nil {
		t.Fatal(err)
	}
	// The same line again changes nothing. The line of another run does not
	// replace what is saved.
	if _, err := w.s.ConnectIntune(w.ctx, "admin", p.ID, Intune{TenantID: strings.ToUpper(app.TenantID), ClientID: " " + app.ClientID}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.ConnectIntune(w.ctx, "admin", p.ID, Intune{TenantID: app.TenantID, ClientID: app.TenantID}); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "already connected") {
		t.Fatalf("connected to another app registration: %v", err)
	}
	if w.count("SELECT count(*) FROM scep_profiles WHERE stopped_ms=1") != 1 {
		t.Fatal("the same line started a stopped profile")
	}
	if n := w.count("SELECT count(*) FROM audit_log WHERE action='scep.profile_changed'"); n != 2 {
		t.Fatalf("%d changes recorded", n)
	}
	in.Enabled, in.Intune = &on, &app
	next, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	if next.Status != "stopped" {
		t.Fatalf("turning it on ended the stop: %s", next.Status)
	}
	w.ok(w.s.Resume(w.ctx, "admin", p.ID))
	if next = w.load(p); next.Status != "active" || next.IntuneCertificate.Fingerprint != p.IntuneCertificate.Fingerprint {
		t.Fatalf("connected = %+v", next)
	}
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
	// Open reports belong to the app registration, so there is no way back to none.
	in.Intune = nil
	if _, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in); !errors.Is(err, ErrInput) {
		t.Fatalf("disconnected: %v", err)
	}
	in.Authorization = AuthManual
	if next, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err != nil || next.Status != "active" {
		t.Fatalf("status = %q %v", next.Status, err)
	}
	if _, err := w.s.ConnectIntune(w.ctx, "admin", p.ID, app); !errors.Is(err, ErrConflict) {
		t.Fatalf("connected a profile without Intune: %v", err)
	}
}

// Saving the IDs changes what a grant was given for, so the grant comes last.
func TestIntuneConnectsBeforeTheProductionGrant(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvProduction, nil)
	p, _ := w.profile("Notebooks", AuthIntune, nil)
	if p.Status != "connect_needed" {
		t.Fatalf("status = %q", p.Status)
	}
	w.approveGrant(p.ID)
	if _, err := w.s.Grant(w.ctx, "admin", p.ID, 30); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "connect this profile to Intune first") {
		t.Fatalf("grant = %v", err)
	}
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	next, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	if next.Status != "grant_needed" {
		t.Fatalf("status = %q", next.Status)
	}
	if script, err := w.s.IntuneScript(w.ctx, p.ID); err != nil || !strings.Contains(script.Script, "Approve = $true") {
		t.Fatalf("the script leaves the approval out: %v", err)
	}
}

// pwsh runs testdata/intune_graph.ps1, which every machine that runs the tests
// can do, because the checks of this repository need PowerShell 7 themselves.
func pwsh(t *testing.T, job, out any) {
	t.Helper()
	raw, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "job.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var problem strings.Builder
	cmd := exec.CommandContext(t.Context(), "pwsh", "-NoProfile", "-NonInteractive", "-File", filepath.Join("testdata", "intune_graph.ps1"), file)
	cmd.Stderr = &problem
	answer, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s%s", err, answer, problem.String())
	}
	if err := json.Unmarshal(answer, out); err != nil {
		t.Fatalf("%v\n%s", err, answer)
	}
}

type scriptValues struct {
	TenantID, ClientID, ProfileID, AppName, AppUniqueName, Verify, Certificate string
	Certificates                                                               []struct {
		Name, File, Marker, Data string
		Root                     bool
	}
	Scep *struct {
		Name, Marker, Subject, KeySize, KeyUsage, URL string
		DNSName                                       string
		ValidityDays, RenewalThreshold                int
		ExtendedKeyUsages                             []struct{ Name, ObjectIdentifier string }
	}
}

func TestIntuneScriptHoldsTheProfile(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Notebooks", AuthIntune, func(in *ProfileInput) { in.ExtendedUsage = []string{"client_auth"} })
	got, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	var all []scriptValues
	pwsh(t, map[string]any{"parse": []string{got.Script}}, &all)
	v := all[0]
	block, _ := pem.Decode([]byte(p.IntuneCertificate.PEM))
	chain, err := w.s.ca.Chain(w.ctx, w.s.db(), w.ca)
	w.ok(err)
	if v.TenantID != "" || v.ClientID != "" || v.ProfileID != p.ID || v.AppName != "VERNIMP Notebooks" || v.AppUniqueName != "vernimp-"+p.ID || v.Verify != "" || v.Certificate != base64.StdEncoding.EncodeToString(block.Bytes) {
		t.Errorf("app = %+v", v)
	}
	if len(v.Certificates) != 1 || !v.Certificates[0].Root || v.Certificates[0].Name != "VERNIMP Notebooks, root CA" || v.Certificates[0].Data != base64.StdEncoding.EncodeToString(chain[0].Raw) ||
		v.Certificates[0].Marker != "[VERNIMP "+p.ID+" "+pki.Fingerprint(chain[0])+"]" {
		t.Errorf("certificates = %+v", v.Certificates)
	}
	s := v.Scep
	if s.Name != "VERNIMP Notebooks, device certificate" || s.Subject != "CN=Printer {{AAD_Device_ID}}" || s.KeySize != "size2048" || s.KeyUsage != "keyEncipherment,digitalSignature" || s.URL != p.URL ||
		s.ValidityDays != 30 || s.RenewalThreshold != 20 || s.DNSName != "" || got.ValiditySeconds != 30*86400 || got.ValidityReadAt != nil || got.RenewalThreshold != 20 || len(s.ExtendedKeyUsages) != 1 || s.ExtendedKeyUsages[0].Name != "Client Authentication" || s.ExtendedKeyUsages[0].ObjectIdentifier != "1.3.6.1.5.5.7.3.2" {
		t.Errorf("SCEP profile = %+v", s)
	}
	if got.AppName != v.AppName || got.SCEPProfile != s.Name || got.Subject != s.Subject || !slices.Equal(got.CertificateProfiles, []string{v.Certificates[0].Name}) || got.Missing != "" {
		t.Errorf("answer = %+v", got)
	}
	// The key never leaves VERNIMP, and the script can be pasted into a terminal.
	if strings.Contains(got.Script, "PRIVATE") || strings.ContainsFunc(got.Script, func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }) {
		t.Error("the script holds a key or a character that a terminal could act on")
	}

	// Other profiles get no script.
	other, _ := w.profile("Printers", AuthManual, nil)
	if _, err := w.s.IntuneScript(w.ctx, other.ID); !errors.Is(err, ErrInput) {
		t.Errorf("manual profile: %v", err)
	}
	w.clk.Advance(400 * 24 * time.Hour)
	if _, err := w.s.IntuneScript(w.ctx, p.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("expired certificate: %v", err)
	}
}

// A profile with lists gets the script of release 0.1.48, byte for byte.
func TestIntuneScriptOfListsStaysTheSame(t *testing.T) {
	t.Parallel()
	const values = `    $v = @{
        TenantId = ''
        ClientId = ''
        ProfileId = 'scp_1'
        AppName = 'VERNIMP Notebooks'
        AppUniqueName = 'vernimp-scp_1'
        Verify = ''
        Approve = $false
        Certificate = 'YXBw'
        Certificates = @(
            @{ Name = 'VERNIMP Notebooks, root CA'; Root = $true; File = 'vernimp-4813494d.cer'; Marker = '[VERNIMP scp_1 4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2]'
               Data = 'cm9vdA==' }
        )
        Scep = @{
            Name = 'VERNIMP Notebooks, device certificate'
            Marker = '[VERNIMP scp_1 SCEP]'
            Subject = '%s'
            DnsName = '%s'
            ValidityDays = 365
            RenewalThreshold = 20
            KeySize = 'size2048'
            KeyUsage = 'digitalSignature'
            ExtendedKeyUsages = @(
                @{ name = 'Client Authentication'; objectIdentifier = '1.3.6.1.5.5.7.3.2' }
            )
            Url = 'https://scep.example.test/scep/scp_1'
        }
    }
`
	for _, tc := range []struct {
		names                      Names
		subject, vernimpDNS, adDNS string
	}{
		{Names{CommonNames: []string{"kiosk", "Device-*"}, DNS: []string{"*.devices.example.test"}}, "CN=Device-{{AAD_Device_ID}}", "", ""},
		{Names{CommonNames: []string{"*"}, Subject: map[string][]string{"OU": {"Sales"}}}, "CN={{AAD_Device_ID}}", "", ""},
		{Names{DNS: []string{"vpn.example.test", "*.devices.example.test"}, UPNSuffixes: []string{"example.test"}}, "CN={{AAD_Device_ID}}.devices.example.test", "", "{{AAD_Device_ID}}.devices.example.test"},
	} {
		for issuer, dns := range map[string]string{issuerVernimp: tc.vernimpDNS, issuerADCS: tc.adDNS} {
			p := Profile{ID: "scp_1", Issuer: issuer, URL: "https://scep.example.test/scep/scp_1", IntuneCertificate: &IntuneCertificate{PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("app")}))}}
			p.Name, p.Settings = "Notebooks", Settings{Authorization: AuthIntune, Names: tc.names}
			d := intuneDevices{keyUsage: "digitalSignature", usages: [][2]string{{"Client Authentication", "1.3.6.1.5.5.7.3.2"}}, validity: 365 * 24 * time.Hour, threshold: 20, chain: []*x509.Certificate{{Raw: []byte("root")}}}
			d.subject, d.dnsName = p.intuneSubject()
			got, err := intuneScript(p, d, "")
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.Replace(intuneSetup, intuneValues, fmt.Sprintf(values, tc.subject, dns), 1); got.Script != want {
				t.Errorf("%s %+v: the script changed: %q, %q", issuer, tc.names, d.subject, d.dnsName)
			}
		}
	}
}

func TestIntuneScriptAsksForAtMost24Months(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, func(p *issuingca.Policy) { p.LeafValidityDays = 1095 })
	p, _ := w.profile("Notebooks", AuthIntune, func(in *ProfileInput) { in.ValidityDays, in.RenewalDays = 1095, 110 })
	got, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	// The certificate still lasts 1095 days, and the threshold counts from that.
	if !strings.Contains(got.Script, "ValidityDays = 730\n") || got.ValiditySeconds != 1095*86400 || got.RenewalThreshold != 10 {
		t.Errorf("validity %d s, threshold %d %%, missing %q", got.ValiditySeconds, got.RenewalThreshold, got.Missing)
	}
}

func TestIntuneScriptQuotesEveryValue(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Notebooks", AuthIntune, nil)
	devices, missing, err := w.s.intuneDevices(w.ctx, p)
	if err != nil || missing != "" {
		t.Fatal(missing, err)
	}
	names := []string{
		`It's $HOME $(Remove-Item x) "quoted" ` + "`n `$x",
		"typographic \u2018one\u2019 \u201atwo\u201b \u201cthree\u201d",
		"'; Remove-Item x; '", "' } } #>", "'@\n'@ \"@", "a\r\nb\u2028c\u2029d\u0085e", "escape \x1b[31m bell \a tab \t nul \x00", "bidi \u202e\u2066 zero\u200bwidth",
		"@{x=1} | % { $_ } & ; %PATH% {0}", "Gerate Übersee 東京 🖨", "''''",
	}
	var scripts []string
	for _, name := range names {
		p.Name, devices.subject = name, "CN="+name
		p.URL = "https://example.test/" + name
		out, err := intuneScript(p, devices, "")
		w.ok(err)
		scripts = append(scripts, out.Script)
	}
	var all []scriptValues
	pwsh(t, map[string]any{"parse": scripts}, &all)
	shown := strings.NewReplacer("\r", " ", "\n", " ", "\u2028", " ", "\u2029", " ", "\u0085", " ", "\x1b", " ", "\a", " ", "\t", " ", "\x00", " ", "\u202e", " ", "\u2066", " ", "\u200b", " ")
	for i, name := range names {
		want := shown.Replace(name)
		if v := all[i]; v.AppName != "VERNIMP "+want || v.Scep.Subject != "CN="+want || v.Scep.URL != "https://example.test/"+want || v.Certificates[0].Name != "VERNIMP "+want+", root CA" {
			t.Errorf("%q became %q, %q", name, v.AppName, v.Scep.Subject)
		}
	}
}

func TestIntuneScriptFitsTheProfile(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, func(p *issuingca.Policy) { p.LeafValidityDays = 365 })
	const id = "00000000-0000-4000-8000-000000000001"
	n := 0
	derive := func(change func(*ProfileInput)) (intuneDevices, string) {
		t.Helper()
		n++
		p, _ := w.profile("Profile "+string(rune('a'+n)), AuthIntune, change)
		d, missing, err := w.s.intuneDevices(w.ctx, p)
		w.ok(err)
		if missing == "" {
			// What the script tells Intune to request is what the profile allows.
			cn := strings.Replace(strings.TrimPrefix(d.subject, "CN="), intuneDevice, id, 1)
			r := &request{identity: identity{Subject: []attribute{{"CN", cn}}}, keyType: "rsa-2048"}
			if err := p.allow(r); err != nil || len(cn) > 64 || r.identity.commonName() != cn {
				t.Errorf("the profile refuses %q: %v", cn, err)
			}
		}
		return d, missing
	}
	if d, _ := derive(func(in *ProfileInput) { in.Names = Names{DNS: []string{"vpn.example.test", "*.devices.example.test"}} }); d.subject != "CN={{AAD_Device_ID}}.devices.example.test" {
		t.Errorf("subject = %q", d.subject)
	}
	if d, _ := derive(func(in *ProfileInput) { in.Names = Names{CommonNames: []string{"a=*", "*,*", "*"}} }); d.subject != "CN={{AAD_Device_ID}}" {
		t.Errorf("subject = %q", d.subject)
	}
	if d, _ := derive(func(in *ProfileInput) {
		in.KeyTypes, in.KeyUsages, in.ValidityDays, in.RenewalDays = []string{"rsa-2048", "rsa-4096"}, []string{"digital_signature"}, 100, 7
	}); d.keyUsage != "digitalSignature" || d.threshold != 7 || d.validity != 100*24*time.Hour {
		t.Errorf("devices = %+v", d)
	}
	if d, _ := derive(func(in *ProfileInput) { in.ValidityDays, in.RenewalDays = 365, 4 }); d.threshold != 1 {
		t.Errorf("threshold = %d", d.threshold)
	}
	if _, missing := derive(func(in *ProfileInput) { in.ValidityDays, in.RenewalDays = 365, 3 }); !strings.Contains(missing, "renewal window") {
		t.Errorf("a window below one percent: %q", missing)
	}
	if _, missing := derive(func(in *ProfileInput) { in.KeyTypes = []string{"rsa-3072", "rsa-4096"} }); !strings.Contains(missing, "Allow RSA 2048") {
		t.Errorf("no key for the TPM: %q", missing)
	}
	const wantListMissing = "None of the allowed names fits a whole group of devices. Allow a common name with an asterisk, for example Device-*, or a DNS name with at most 28 characters after the asterisk, for example *.devices.example.test."
	for _, names := range []Names{{DNS: []string{"vpn.example.test"}}, {DNS: []string{"*.a-domain-that-is-too-long.example.test"}}, {EmailDomains: []string{"example.test"}}} {
		if _, missing := derive(func(in *ProfileInput) { in.Names = names }); missing != wantListMissing {
			t.Errorf("%+v: %q, want %q", names, missing, wantListMissing)
		}
	}
	// AD CS gets the request unchanged, so the device sends the name in both places.
	for want, names := range map[string]Names{
		"CN={{AAD_Device_ID}}.devices.example.test": {DNS: []string{"vpn.example.test", "*.devices.example.test"}},
		"CN=Device-{{AAD_Device_ID}}":               {CommonNames: []string{"Device-*"}, DNS: []string{"*.devices.example.test"}},
		"":                                          {DNS: []string{"vpn.example.test", "*.a-domain-that-is-too-long.example.test"}},
	} {
		p := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"}, Names: names}}
		subject, dnsName := p.intuneSubject()
		if subject != want || (dnsName != "") != (len(names.CommonNames) == 0 && want != "") {
			t.Errorf("%+v: %q and %q", names, subject, dnsName)
		}
		if subject == "" {
			continue
		}
		cn := strings.Replace(strings.TrimPrefix(subject, "CN="), intuneDevice, id, 1)
		r := &request{identity: identity{Subject: []attribute{{"CN", cn}}}, keyType: "rsa-2048"}
		if dnsName != "" {
			if err := p.allow(r); err == nil {
				t.Error("the common name alone was allowed")
			}
			r.identity.SANs = []pki.SAN{{Type: pki.SANDNS, Value: strings.Replace(dnsName, intuneDevice, id, 1)}}
		}
		if err := p.allow(r); err != nil {
			t.Errorf("the profile refuses %q with %v: %v", cn, r.identity.SANs, err)
		}
	}
	// Without the profiles the script still makes the app registration.
	p, _ := w.profile("By name", AuthIntune, func(in *ProfileInput) { in.Names = Names{DNS: []string{"vpn.example.test"}} })
	got, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	var all []scriptValues
	pwsh(t, map[string]any{"parse": []string{got.Script}}, &all)
	if got.Missing == "" || got.Verify != "" || got.SCEPProfile != "" || got.CertificateProfiles != nil || got.AppName == "" || all[0].Scep != nil || all[0].Certificates != nil {
		t.Errorf("answer = %+v, values = %+v", got, all[0])
	}
}

type graphRun struct {
	Answer     string `json:"answer"`
	StopBefore int    `json:"stopBefore,omitempty"`
	StopAfter  int    `json:"stopAfter,omitempty"`
	NoIntune   bool   `json:"noIntune,omitempty"`
	Refuse     string `json:"refuse,omitempty"`
	// Meanwhile holds what somebody adds to each list of the app registration
	// while the first change of the script gets no object.
	Meanwhile map[string]any `json:"meanwhile,omitempty"`
	// Change is what somebody sets on the app registration of the script
	// before this run starts.
	Change map[string]any `json:"change,omitempty"`
	// GatewayAfter answers this write with 504 after the change. Down is how many
	// reads fail after the write StopAfter names.
	GatewayAfter int `json:"gatewayAfter,omitempty"`
	Down         int `json:"down,omitempty"`
}

type graphScenario struct {
	Script string `json:"script"`
	Late   int    `json:"late"`
	// ProfileLate is how long Intune lists a new profile not yet.
	ProfileLate int              `json:"profileLate,omitempty"`
	Apps        []map[string]any `json:"apps"`
	Profiles    []map[string]any `json:"profiles"`
	// Principals and Grants are there before the first run.
	Principals []map[string]any `json:"principals,omitempty"`
	Grants     []map[string]any `json:"grants,omitempty"`
	Runs       []graphRun       `json:"runs"`
}

type graphResult struct {
	Apps, Principals, Grants, Profiles []map[string]any
	Asked, Slept, MaxRetry, Repeated   int
	Runs                               []struct {
		Output           []string
		Problem          string
		Writes           int
		Early, Connected bool
		Scopes           []string
	}
}

func (r graphResult) last() string {
	out := r.Runs[len(r.Runs)-1].Output
	if len(out) == 0 {
		return ""
	}
	return out[len(out)-1]
}

const graphTenant = "00000000-0000-4000-8000-0000000000aa"

// The script runs in PowerShell against a copy of Graph in memory. That proves
// its own logic. It does not prove what Microsoft answers.
func TestIntuneScriptConnectsATenant(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	const awkward = "Office's \u2018new\u2019 $devices"
	p, _ := w.profile(awkward, AuthIntune, nil)
	first, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Intune = &Intune{TenantID: graphTenant, ClientID: intunedouble.Client}
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	again, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	if !strings.Contains(again.Script, "ClientId = '"+intunedouble.Client+"'") {
		t.Fatalf("script of a connected profile = %+v", again)
	}
	in.Intune.TenantID = "00000000-0000-4000-8000-0000000000bb"
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	elsewhere, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)

	yes := graphRun{Answer: "yes"}
	// Things of other people carry the same names, and one names another profile.
	apps := []map[string]any{{"id": "x1", "appId": "x1", "displayName": first.AppName}, {"id": "x2", "appId": "x2", "displayName": "Other", "uniqueName": "vernimp-" + p.ID + "0"}, {"id": "x3", "appId": "x3", "displayName": "Third", "notes": ""}}
	profiles := []map[string]any{{"id": "y1", "displayName": first.SCEPProfile}, {"id": "y2", "displayName": first.CertificateProfiles[0], "description": "mine"}, {"id": "y3", "displayName": "Other"}}
	scenario := func(script string, late int, runs ...graphRun) graphScenario {
		return graphScenario{Script: script, Late: late, Apps: apps, Profiles: profiles, Runs: runs}
	}
	late := graphRun{Answer: "yes", StopAfter: 1}
	const writes = 8 // app, certificate, permissions, service principal, two grants, two Intune profiles
	jobs := []graphScenario{
		scenario(first.Script, 0, yes, yes),
		scenario(first.Script, 3, yes),
		scenario(first.Script, 0, graphRun{Answer: "no"}, graphRun{}),
		scenario(first.Script, 0, graphRun{Answer: "yes", NoIntune: true}, graphRun{Answer: "yes", Refuse: "deviceConfigurations"}),
		scenario(elsewhere.Script, 0, yes),
		scenario(again.Script, 0, yes), // no such app registration
	}
	old := map[string]any{"type": "AsymmetricX509Cert", "usage": "Verify", "key": "b2xk", "displayName": "old", "endDateTime": "2099-01-01T00:00:00Z"}
	expired := map[string]any{"type": "AsymmetricX509Cert", "usage": "Verify", "key": "ZXhwaXJlZA==", "displayName": "expired", "endDateTime": "2001-01-01T00:00:00Z"}
	foreign := map[string]any{"resourceAppId": "00000003-0000-0000-c000-000000000000", "resourceAccess": []any{map[string]any{"id": "other", "type": "Scope"}}}
	connected := scenario(again.Script, 0, yes, yes)
	connected.Apps = append(slices.Clone(apps), map[string]any{"id": "mine", "appId": intunedouble.Client, "displayName": "Made by hand", "keyCredentials": []any{old, expired}, "requiredResourceAccess": []any{foreign}})
	double := scenario(first.Script, 0, yes)
	double.Profiles = []map[string]any{{"id": "d1", "displayName": "Copy", "description": "[VERNIMP " + p.ID + " SCEP]"}, {"id": "d2", "displayName": "Copy", "description": "[VERNIMP " + p.ID + " SCEP]"}}
	// Somebody changed the app registration of the script. It is still found, or
	// not shown yet, and keeps its permissions either way.
	changed := func(late int) graphScenario {
		s := scenario(first.Script, 0, yes)
		s.Apps = append(slices.Clone(apps), map[string]any{"id": "mine", "appId": "mine", "uniqueName": "vernimp-" + p.ID, "displayName": "Renamed", "notes": "ours", "late": late, "keyCredentials": []any{old}, "requiredResourceAccess": []any{foreign}})
		return s
	}
	jobs = append(jobs, connected, double, scenario(first.Script, 2, late, yes), scenario(first.Script, 40, late, yes), changed(0), changed(2),
		scenario(first.Script, 0, graphRun{Answer: "yes", Meanwhile: map[string]any{"keyCredentials": old, "requiredResourceAccess": map[string]any{"resourceAppId": "theirs", "resourceAccess": []any{map[string]any{"id": "other", "type": "Role"}}}}}))
	interrupted := len(jobs)
	for k := 1; k <= writes; k++ {
		jobs = append(jobs, scenario(first.Script, 0, graphRun{Answer: "yes", StopBefore: k}, yes), scenario(first.Script, 0, graphRun{Answer: "yes", StopAfter: k}, yes))
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)

	complete := func(name string, r graphResult) {
		t.Helper()
		if len(r.Apps) != 4 || len(r.Principals) != 1 || len(r.Grants) != 2 || len(r.Profiles) != 5 {
			t.Fatalf("%s: %d apps, %d principals, %d grants, %d profiles\n%+v", name, len(r.Apps), len(r.Principals), len(r.Grants), len(r.Profiles), r.Runs)
		}
		app := r.Apps[3]
		if want := "VERNIMP-INTUNE:" + p.ID + ":" + graphTenant + ":" + app["appId"].(string); r.last() != want {
			t.Errorf("%s: last line %q, want %q", name, r.last(), want)
		}
		keys := app["keyCredentials"].([]any)
		if app["displayName"] != first.AppName || app["signInAudience"] != "AzureADMyOrg" || len(keys) != 1 || app["passwordCredentials"] != nil || len(app["requiredResourceAccess"].([]any)) != 2 {
			t.Errorf("%s: app = %+v", name, app)
		}
		trusted, scep := r.Profiles[3], r.Profiles[4]
		if trusted["destinationStore"] != "computerCertStoreRoot" || trusted["displayName"] != first.CertificateProfiles[0] || trusted["assignments"] != nil ||
			!strings.HasSuffix(scep["rootCertificate@odata.bind"].(string), "('"+trusted["id"].(string)+"')") {
			t.Errorf("%s: trusted = %+v", name, trusted)
		}
		want := map[string]any{"certificateStore": "machine", "subjectNameFormat": "custom", "subjectNameFormatString": "CN=Printer {{AAD_Device_ID}}", "subjectAlternativeNameType": "none", "keySize": "size2048",
			"keyUsage": "keyEncipherment,digitalSignature", "hashAlgorithm": "sha2", "renewalThresholdPercentage": 20.0, "certificateValidityPeriodValue": 30.0, "scepServerUrls": []any{p.URL}, "customSubjectAlternativeNames": nil, "displayName": first.SCEPProfile, "assignments": nil}
		for key, value := range want {
			if !reflect.DeepEqual(scep[key], value) {
				t.Errorf("%s: %s = %v, want %v", name, key, scep[key], value)
			}
		}
		if last := r.Runs[len(r.Runs)-1]; last.Problem != "" {
			t.Errorf("%s: %s", name, last.Problem)
		}
		for i, run := range r.Runs {
			if run.Early || run.Connected {
				t.Errorf("%s: run %d changed something before the answer, or stayed signed in", name, i)
			}
		}
	}
	complete("clean", got[0])
	if r := got[0]; r.Runs[0].Writes != writes || r.Runs[1].Writes != 0 || r.Asked != 2 || !strings.Contains(strings.Join(r.Runs[0].Output, "\n"), "Tenant: Example Tenant ("+graphTenant+")") || !strings.Contains(strings.Join(r.Runs[1].Output, "\n"), "already exists and was not changed") {
		t.Errorf("clean: %d and %d changes, asked %d times\n%+v", r.Runs[0].Writes, r.Runs[1].Writes, r.Asked, r.Runs)
	}
	complete("late objects", got[1])
	if got[1].Slept == 0 {
		t.Error("late objects: the script did not wait")
	}
	for i, words := range map[int][]string{2: {"", ""}, 3: {"does not have Microsoft Intune", "403"}, 4: {"belongs to 00000000-0000-4000-8000-0000000000bb"}, 5: {"has no app registration with the client ID"}} {
		for j, run := range got[i].Runs {
			if run.Writes != 0 || run.Connected || !strings.Contains(run.Problem, words[j]) || (words[j] == "") != (run.Problem == "") || strings.HasPrefix(got[i].last(), "VERNIMP-INTUNE") {
				t.Errorf("scenario %d, run %d: %+v", i, j, run)
			}
		}
	}
	for i, r := range got[interrupted:] {
		complete("interrupted "+string(rune('a'+i)), r)
		// A creation whose answer got lost is read back in the same run (F62, F63).
		if k := i/2 + 1; i%2 == 1 && (k == 1 || k == 7 || k == 8) {
			if r.Runs[0].Problem != "" || r.Runs[0].Writes != writes {
				t.Errorf("interrupted %d: a lost answer to a creation is not read back: %+v", i, r.Runs[0])
			}
			continue
		}
		if r.Runs[0].Problem == "" || r.Runs[0].Connected || !strings.Contains(r.Runs[0].Output[len(r.Runs[0].Output)-1], "Run it again") {
			t.Errorf("interrupted %d: %+v", i, r.Runs[0])
		}
	}
	// The first run ended right after the app was made, and Graph does not show it yet.
	complete("interrupted and late", got[8])
	if r := got[9]; len(r.Apps) != 4 || r.Runs[1].Problem == "" {
		t.Errorf("never visible: %d apps, %+v", len(r.Apps), r.Runs)
	}
	if r := got[7]; !strings.Contains(r.Runs[0].Problem, "Intune has 2 profiles") || r.last() == "" || strings.HasPrefix(r.last(), "VERNIMP-INTUNE") {
		t.Errorf("two marked profiles: %+v", r.Runs)
	}
	for i, name := range []string{"Renamed", first.AppName} {
		r := got[10+i]
		app := r.Apps[3]
		access := app["requiredResourceAccess"].([]any)
		if len(r.Apps) != 4 || r.Runs[0].Problem != "" || app["displayName"] != name || app["notes"] != "ours" || len(app["keyCredentials"].([]any)) != 2 || len(access) != 2 || len(access[0].(map[string]any)["resourceAccess"].([]any)) != 2 {
			t.Errorf("changed app %d = %+v\n%+v", i, app, r.Runs)
		}
	}
	r := got[12]
	app := r.Apps[3]
	if keys, access := app["keyCredentials"].([]any), app["requiredResourceAccess"].([]any); r.Runs[0].Problem != "" || len(keys) != 2 || len(access) != 3 {
		t.Errorf("a change made while the script waited is lost: %+v\n%+v", app, r.Runs)
	}
	// Two profiles can have the same name, so the last lines hold the IDs too.
	if r := got[0]; !strings.Contains(strings.Join(r.Runs[0].Output, "\n"), first.SCEPProfile+" ("+r.Profiles[4]["id"].(string)+")") {
		t.Errorf("the output does not name the profile ID: %q", r.Runs[0].Output)
	}
	// An app that was made by hand keeps what it has.
	r, app = got[6], got[6].Apps[3]
	keys, access := app["keyCredentials"].([]any), app["requiredResourceAccess"].([]any)
	if len(r.Apps) != 4 || app["displayName"] != "Made by hand" || app["notes"] != nil || len(keys) != 3 || keys[0].(map[string]any)["key"] != "b2xk" || len(access) != 2 || len(access[0].(map[string]any)["resourceAccess"].([]any)) != 2 ||
		len(r.Principals) != 1 || len(r.Grants) != 2 || r.Runs[1].Writes != 0 || strings.Contains(strings.Join(r.Runs[1].Output, "\n"), "VERNIMP-INTUNE") {
		t.Errorf("existing app = %+v\n%+v", app, r.Runs)
	}
}

// authority makes a CA certificate. Without a parent it signs itself.
func authority(t *testing.T, name string, key *rsa.PrivateKey, parent *x509.Certificate, parentKey *rsa.PrivateKey, now time.Time) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIntuneScriptSendsTheChainToTheRoot(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	now := w.clk.Now()
	keys := []*rsa.PrivateKey{deviceKey(t, 1), deviceKey(t, 2), deviceKey(t, 3), deviceKey(t, 4)}
	root := authority(t, "Root", keys[0], nil, nil, now)
	middle := authority(t, "Middle", keys[1], root, keys[0], now)
	issuer := authority(t, "Issuer", keys[2], middle, keys[1], now)
	stranger := authority(t, "Stranger", keys[3], nil, nil, now)
	path := pathToRoot([]*x509.Certificate{issuer, stranger, root, middle})
	if len(path) != 3 || path[0] != issuer || path[1] != middle || path[2] != root {
		t.Fatalf("path has %d certificates", len(path))
	}
	for name, certs := range map[string][]*x509.Certificate{"none": nil, "no root": {issuer, middle, stranger}} {
		if pathToRoot(certs) != nil {
			t.Errorf("%s: a path", name)
		}
	}
	p, _ := w.profile("Notebooks", AuthIntune, nil)
	d, _, err := w.s.intuneDevices(w.ctx, p)
	w.ok(err)
	d.chain = path
	out, err := intuneScript(p, d, "")
	w.ok(err)
	if out.Verify != "" {
		t.Errorf("verify = %q", out.Verify)
	}
	p.Issuer, p.Template = issuerADCS, "Device"
	d.assumed, d.dnsName = true, "{{AAD_Device_ID}}.example.test"
	named, err := intuneScript(p, d, "")
	if err != nil || !strings.Contains(named.Verify, "template Device are valid, so the script assumes one year") || !strings.Contains(named.Script, "Verify = 'VERNIMP does not know") || named.ValiditySeconds != 0 || named.RenewalThreshold != 20 {
		t.Errorf("verify = %q %v", named.Verify, err)
	}
	if want := []string{"VERNIMP Notebooks, issuing CA", "VERNIMP Notebooks, intermediate CA 1", "VERNIMP Notebooks, root CA"}; !slices.Equal(out.CertificateProfiles, want) {
		t.Errorf("profiles = %q", out.CertificateProfiles)
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": []graphScenario{{Script: out.Script, Apps: []map[string]any{}, Profiles: []map[string]any{}, Runs: []graphRun{{Answer: "y"}}},
		{Script: named.Script, Apps: []map[string]any{}, Profiles: []map[string]any{}, Runs: []graphRun{{Answer: "y"}, {Answer: "y"}}}}}, &got)
	if r := got[1]; r.Runs[1].Writes != 0 || !reflect.DeepEqual(r.Profiles[3]["customSubjectAlternativeNames"], []any{map[string]any{"sanType": "domainNameService", "name": "{{AAD_Device_ID}}.example.test"}}) || r.Profiles[3]["subjectAlternativeNameType"] != "none" {
		t.Errorf("result = %+v", r)
	}
	if r := got[0]; r.Runs[0].Problem != "" || len(r.Profiles) != 4 || r.Profiles[0]["destinationStore"] != "computerCertStoreIntermediate" || r.Profiles[1]["destinationStore"] != "computerCertStoreIntermediate" ||
		r.Profiles[2]["trustedRootCertificate"] != base64.StdEncoding.EncodeToString(root.Raw) || !strings.Contains(r.Profiles[3]["rootCertificate@odata.bind"].(string), r.Profiles[2]["id"].(string)) {
		t.Errorf("result = %+v", r)
	}
}

// F62 and F63: Graph did what the script asked, but its answer got lost, and
// Graph shows the new object only later. The script reads back what it made
// and never sends the same creation twice.
func TestIntuneScriptReconcilesALostAnswer(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Printers", AuthIntune, nil)
	s, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	run := func(late, profileLate int, runs ...graphRun) graphScenario {
		return graphScenario{Script: s.Script, Late: late, ProfileLate: profileLate, Apps: []map[string]any{}, Profiles: []map[string]any{}, Runs: runs}
	}
	const writes = 8 // app, certificate, permissions, service principal, two grants, two Intune profiles
	jobs := []graphScenario{
		run(2, 0, graphRun{Answer: "yes", StopAfter: 1}),  // the app registration
		run(0, 2, graphRun{Answer: "yes", StopAfter: 7}),  // the profile of the root
		run(0, 2, graphRun{Answer: "yes", StopAfter: 8}),  // the SCEP profile
		run(0, 99, graphRun{Answer: "yes", StopAfter: 8}), // Intune never lists it
		// The first run gave up, somebody renamed the app registration that Entra
		// ID still does not show, and the script runs again.
		run(40, 0, graphRun{Answer: "yes", StopAfter: 1}, graphRun{Answer: "yes", Change: map[string]any{"displayName": "Renamed", "signInAudience": "AzureADMultipleOrgs"}}),
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)

	for i, r := range got[:3] {
		run := r.Runs[0]
		if run.Problem != "" || run.Writes != writes || len(r.Apps) != 1 || len(r.Profiles) != 2 || !strings.HasPrefix(r.last(), "VERNIMP-INTUNE:") {
			t.Errorf("lost answer %d: %d writes, %d apps, %d profiles, problem %q\n%q", i, run.Writes, len(r.Apps), len(r.Profiles), run.Problem, run.Output)
		}
	}
	if r := got[3]; r.Runs[0].Writes != writes || len(r.Profiles) != 2 || !strings.Contains(r.Runs[0].Problem, s.SCEPProfile) || !strings.Contains(r.Runs[0].Problem, "[VERNIMP "+p.ID+" SCEP]") {
		t.Errorf("profile never listed: %d writes, %d profiles, %q", r.Runs[0].Writes, len(r.Profiles), r.Runs[0].Problem)
	}
	r := got[4]
	if r.Runs[0].Writes != 1 || r.Runs[0].Problem == "" || len(r.Apps) != 1 {
		t.Errorf("app never shown in the first run: %d writes, %d apps, %q", r.Runs[0].Writes, len(r.Apps), r.Runs[0].Problem)
	}
	if out := strings.Join(r.Runs[1].Output, "\n"); !strings.Contains(out, "earlier run") {
		t.Errorf("the second run gives the app registration its first name and audience again without saying so:\n%s\n%+v", out, r.Apps)
	}
}

// After the review of F62/F63: the connection stays down after a lost answer,
// the Graph module repeats a creation by itself, and a second run after a lost
// answer says nothing untrue.
func TestIntuneScriptSurvivesWhatFollowsALostAnswer(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Printers", AuthIntune, nil)
	s, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	run := func(late, profileLate int, runs ...graphRun) graphScenario {
		return graphScenario{Script: s.Script, Late: late, ProfileLate: profileLate, Apps: []map[string]any{}, Profiles: []map[string]any{}, Runs: runs}
	}
	jobs := []graphScenario{
		run(0, 2, graphRun{Answer: "yes", StopAfter: 8, Down: 2}),   // the SCEP profile, reads fail for a while
		run(0, 99, graphRun{Answer: "yes", StopAfter: 8, Down: 99}), // and never come back
		run(2, 0, graphRun{Answer: "yes", StopAfter: 1, Down: 2}),   // the app registration
		run(0, 99, graphRun{Answer: "yes", StopAfter: 1, Down: 99}),
		run(0, 0, graphRun{Answer: "yes", GatewayAfter: 8}), // the module would send the SCEP profile twice
		run(0, 0, graphRun{Answer: "yes", GatewayAfter: 7}),
		// An earlier run made the app registration, which Entra ID still does not show; the answer to the next upsert is lost too.
		run(40, 0, graphRun{Answer: "yes", StopAfter: 1}, graphRun{Answer: "yes", StopAfter: 1}),
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)
	for _, i := range []int{0, 2} {
		if r := got[i]; r.Runs[0].Problem != "" || len(r.Apps) != 1 || len(r.Profiles) != 2 {
			t.Errorf("reads failed for a while %d: %d apps, %d profiles, %q", i, len(r.Apps), len(r.Profiles), r.Runs[0].Problem)
		}
	}
	for _, i := range []int{1, 3} {
		if r := got[i]; !strings.Contains(r.Runs[0].Problem, "Run the script again in a few minutes") || len(r.Apps) != 1 {
			t.Errorf("reads never came back %d: %q", i, r.Runs[0].Problem)
		}
	}
	for _, i := range []int{4, 5} {
		r := got[i]
		if r.Repeated != 0 || len(r.Profiles) > 2 || r.MaxRetry != 3 {
			t.Errorf("gateway timeout %d: %d repeated by the module, %d profiles, MaxRetry %d afterwards, %q", i, r.Repeated, len(r.Profiles), r.MaxRetry, r.Runs[0].Problem)
		}
	}
	if r := got[6]; len(r.Runs) != 2 || strings.Contains(strings.Join(r.Runs[1].Output, "\n"), "Created the app registration") {
		t.Errorf("a second run says it created an app registration that an earlier run made:\n%q", r.Runs[1].Output)
	}
}
