// Package panosdouble models a PAN-OS firewall on loopback.
package panosdouble

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	Factory      = "factory"
	Management   = "management"
	Portal       = "portal"
	Gateway      = "gateway"
	Inbound      = "protected"
	Admin        = "vernimp"
	profiles     = "/config/shared/ssl-tls-service-profile"
	certificates = "/config/shared/certificate"
	rules        = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules"
)

type Faults struct {
	AuthBodyCode                                                                                                       int
	ContentJob                                                                                                         bool
	ManagementAddressMode                                                                                              string
	AfterEditOwner, AfterEditHistory                                                                                   string
	PartialSibling, ClearPartialJournal, ForeignJob                                                                    bool
	RefuseAuth, Busy, LoseImport, LoseCommit, PartialCommit, RejectKey, NoSerial, ForeignCandidate, CollidingCandidate bool
	AsyncPoll                                                                                                          bool
	InvalidJournal, JournalError, OwnLock, NestedLock, BadModel, FailedJob, RunningJob, StaleJobID, MultipleJobs       bool
	DriftManagement, RunningWrongLeaf, SeparateChain, SelfInterface, HoldJob                                           bool
	Serial, DuplicatePolicy                                                                                            string
}

type journalEdit struct{ owner, history string }

type Double struct {
	Port                       int
	Credential, Pin, FactoryFP string
	mu                         sync.Mutex
	serial, key, pass          string
	faults                     Faults
	objects                    map[string]tls.Certificate
	candidate, running         map[string][]string
	changed                    map[string]bool
	journal                    map[string]journalEdit
	committed                  map[string]bool
	writes                     map[string]int
	jobReads, commits          int
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"lab.example.test", "*.lab.example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   clk.Now().Add(-time.Hour), NotAfter: clk.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTemplate, leafTemplate, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	d := &Double{
		serial: "PA" + hex.EncodeToString(random[:8]), key: hex.EncodeToString(random[8:20]), pass: hex.EncodeToString(random[20:]),
		Pin: pki.SPKIFingerprint(leaf), FactoryFP: pki.Fingerprint(leaf),
		objects:   map[string]tls.Certificate{Factory: {Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
		candidate: map[string][]string{}, running: map[string][]string{},
		changed: map[string]bool{}, journal: map[string]journalEdit{}, committed: map[string]bool{Factory: true}, writes: map[string]int{},
	}
	d.Credential = Admin + ":" + d.key + ":" + d.pass
	for _, path := range []string{
		profiles + "/entry[@name='" + Management + "']/certificate",
		profiles + "/entry[@name='" + Portal + "']/certificate",
		profiles + "/entry[@name='" + Gateway + "']/certificate",
		rules + "/entry[@name='" + Inbound + "']/type/ssl-inbound-inspection/certificates",
	} {
		d.candidate[path], d.running[path] = []string{Factory}, []string{Factory}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.Port = listener.Addr().(*net.TCPAddr).Port
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		path := profiles + "/entry[@name='" + Management + "']/certificate"
		if hello.ServerName == "portal.lab.example.test" || d.faults.SelfInterface && hello.ServerName == "" {
			path = profiles + "/entry[@name='" + Portal + "']/certificate"
		}
		if hello.ServerName == "gateway.lab.example.test" {
			path = profiles + "/entry[@name='" + Gateway + "']/certificate"
		}
		name := Factory
		if values := d.running[path]; len(values) > 0 {
			name = values[0]
		}
		cert := d.objects[name]
		return &cert, nil
	}}
	server := &http.Server{Handler: http.HandlerFunc(d.handle), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(tls.NewListener(listener, cfg)) }()
	t.Cleanup(func() { _ = server.Close() })
	return d
}

func (d *Double) SetFaults(f Faults) { d.mu.Lock(); defer d.mu.Unlock(); d.faults = f }
func (d *Double) SetJournalEntry(path, owner, history string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if owner == "" {
		delete(d.journal, path)
		return
	}
	d.journal[path] = journalEdit{owner, history}
}

func (d *Double) SetCandidate(path string, names ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.candidate[path] = slices.Clone(names)
}

func (d *Double) RemoveKey(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cert := d.objects[name]
	cert.PrivateKey = nil
	d.objects[name] = cert
}

func (d *Double) Count(operation string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.writes[operation]
}
func (d *Double) ChangeIdentity() { d.mu.Lock(); defer d.mu.Unlock(); d.serial += "new" }
func (d *Double) OccupyCertificateName(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.objects[name] = d.objects[Factory]
}
func (d *Double) AddCertificate(name string, req pki.Bundle, key vault.Secret, active bool) error {
	privateKey, err := pki.ParsePKCS8(key)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.objects[name] = tls.Certificate{Certificate: [][]byte{req.Leaf.Raw}, Leaf: req.Leaf, PrivateKey: privateKey}
	d.committed[name] = true
	if active {
		l := profiles + "/entry[@name='" + Portal + "']/certificate"
		d.running[l], d.candidate[l] = []string{name}, []string{name}
	}
	return nil
}
func (d *Double) RunningProfile(name string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if values := d.running[profiles+"/entry[@name='"+name+"']/certificate"]; len(values) == 1 {
		return values[0]
	}
	return ""
}
func (d *Double) RemovePortal() {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := profiles + "/entry[@name='" + Portal + "']/certificate"
	delete(d.candidate, path)
	delete(d.running, path)
}

func answer(w http.ResponseWriter, raw string) {
	w.Header().Set("Content-Type", "application/xml")
	fmt.Fprint(w, raw)
}
func ok(w http.ResponseWriter, body string) {
	answer(w, `<response status="success"><result>`+body+`</result></response>`)
}
func failure(w http.ResponseWriter, code int) {
	answer(w, fmt.Sprintf(`<response status="error" code="%d"/>`, code))
}
func lost(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/api/" || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if d.faults.RefuseAuth || r.Header.Get("X-PAN-KEY") != d.key {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if d.faults.AuthBodyCode != 0 {
		failure(w, d.faults.AuthBodyCode)
		return
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		d.importKey(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		failure(w, 17)
		return
	}
	switch r.PostFormValue("type") {
	case "version":
		serial := d.serial
		if d.faults.NoSerial {
			serial = ""
		}
		if d.faults.Serial != "" {
			serial = d.faults.Serial
		}
		model := "PA-VM"
		if d.faults.BadModel {
			model = "Panorama"
		}
		ok(w, "<serial>"+serial+"</serial><model>"+model+"</model>")
	case "config":
		d.config(w, r)
	case "op":
		d.op(w, r.PostFormValue("cmd"))
	case "commit":
		d.commit(w, r)
	default:
		failure(w, 17)
	}
}

func (d *Double) importKey(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		failure(w, 17)
		return
	}
	defer r.MultipartForm.RemoveAll()
	name := r.FormValue("certificate-name")
	file, _, err := r.FormFile("file")
	if err != nil {
		failure(w, 17)
		return
	}
	defer file.Close()
	pfx, err := io.ReadAll(file)
	defer clear(pfx)
	if err != nil {
		failure(w, 17)
		return
	}
	var issued tls.Certificate
	switch r.FormValue("category") {
	case "certificate":
		d.writes["issuer"]++
		certs, err := pki.ParseCertificatesPEM(pfx)
		if err != nil || len(certs) != 1 || r.FormValue("format") != "pem" || !certs[0].IsCA || r.FormValue("passphrase") != "" {
			failure(w, 12)
			return
		}
		issued = tls.Certificate{Certificate: [][]byte{certs[0].Raw}, Leaf: certs[0]}
	case "keypair":
		d.writes["import"]++
		if d.faults.RejectKey || r.FormValue("type") != "import" || r.FormValue("format") != "pkcs12" || r.FormValue("passphrase") != d.pass {
			failure(w, 12)
			return
		}
		passphrase := vault.SecretString(d.pass)
		defer passphrase.Zero()
		key, bundle, err := pki.DecodePFX(pfx, passphrase)
		if err != nil {
			failure(w, 12)
			return
		}
		issued = tls.Certificate{Certificate: [][]byte{bundle.Leaf.Raw}, PrivateKey: key, Leaf: bundle.Leaf}
		if !d.faults.SeparateChain {
			for _, chain := range bundle.Chain {
				issued.Certificate = append(issued.Certificate, chain.Raw)
			}
		}
	default:
		failure(w, 12)
		return
	}
	if _, exists := d.objects[name]; exists {
		failure(w, 12)
		return
	}
	for other, previous := range d.objects {
		if pki.Fingerprint(previous.Leaf) != pki.Fingerprint(issued.Leaf) {
			continue
		}
		switch d.faults.DuplicatePolicy {
		case "refuse":
			failure(w, 12)
			return
		case "replace":
			for _, selections := range []map[string][]string{d.candidate, d.running} {
				for _, names := range selections {
					if slices.Contains(names, other) {
						failure(w, 12)
						return
					}
				}
			}
			d.objects[other] = issued
			ok(w, "")
			return
		}
	}
	d.objects[name] = issued
	d.changed[certificates+"/entry[@name='"+name+"']"] = true
	if d.faults.LoseImport {
		lost(w)
		return
	}
	ok(w, "")
}

var objectPath = regexp.MustCompile(`^/config/shared/certificate/entry\[@name='([^']+)'\](\[private-key!=''\])?/public-key$`)

func (d *Double) config(w http.ResponseWriter, r *http.Request) {
	path, action := r.PostFormValue("xpath"), r.PostFormValue("action")
	switch action {
	case "complete":
		var completions string
		switch path {
		case profiles + "/entry":
			completions = `<completion value="management"/><completion value="portal"/><completion value="gateway"/>`
		case "/config/devices/entry[@name='localhost.localdomain']/vsys/entry":
			completions = `<completion value="vsys1"/>`
		case rules + "/entry":
			completions = `<completion value="protected"/>`
		case certificates + "/entry":
			for name := range d.objects {
				completions += `<completion value="` + name + `"/>`
			}
		default:
			failure(w, 17)
			return
		}
		ok(w, "<completions>"+completions+"</completions>")
	case "edit":
		d.writes["edit"]++
		if _, ok := d.candidate[path]; !ok {
			failure(w, 7)
			return
		}
		var value struct {
			XMLName xml.Name
			Token   string   `xml:",chardata"`
			Members []string `xml:"member"`
		}
		if err := xml.Unmarshal([]byte(r.PostFormValue("element")), &value); err != nil {
			failure(w, 17)
			return
		}
		switch {
		case value.XMLName.Local == "certificate" && strings.HasSuffix(path, "/certificate"):
			d.candidate[path] = []string{value.Token}
		case value.XMLName.Local == "certificates" && strings.HasSuffix(path, "/certificates"):
			d.candidate[path] = value.Members
		default:
			failure(w, 17)
			return
		}
		if !slices.Equal(d.candidate[path], d.running[path]) {
			d.changed[path] = true
			if d.faults.AfterEditOwner != "" {
				d.journal[path] = journalEdit{d.faults.AfterEditOwner, d.faults.AfterEditHistory}
			}
		} else {
			delete(d.changed, path)
		}
		ok(w, "")
	case "get", "show":
		switch path {
		case "/config/devices/entry[@name='localhost.localdomain']/network/interface":
			if d.faults.SelfInterface || d.faults.ManagementAddressMode != "" {
				address := `<ip><entry name="127.0.0.1/32"/></ip>`
				switch d.faults.ManagementAddressMode {
				case "object", "object-dedicated":
					address = `<ip><entry name="management-address"/></ip>`
				case "dhcp":
					address = `<dhcp-client><enable>yes</enable></dhcp-client>`
				case "dhcp-mixed":
					address += `<dhcp-client><enable>yes</enable></dhcp-client>`
				case "invalid-prefix":
					address = `<ip><entry name="127.0.0.1/not-a-prefix"/></ip>`
				case "nat", "dedicated":
					address = `<ip><entry name="192.0.2.2/32"/></ip>`
				}
				ok(w, `<interface><ethernet><entry name="ethernet1/1"><layer3>`+address+`<interface-management-profile>api-https</interface-management-profile></layer3></entry></ethernet></interface>`)
			} else {
				ok(w, "<interface/>")
			}
			return
		case "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ip-address":
			if d.faults.ManagementAddressMode == "dedicated" || d.faults.ManagementAddressMode == "object-dedicated" {
				ok(w, "<ip-address>127.0.0.1</ip-address>")
				return
			}
			failure(w, 7)
			return
		case "/config/devices/entry[@name='localhost.localdomain']/network/profiles/interface-management-profile/entry[@name='api-https']/https":
			ok(w, "<https>yes</https>")
			return
		case "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/global-protect/global-protect-portal":
			ok(w, `<global-protect-portal><entry name="office"><portal-config><local-address><interface>ethernet1/1</interface></local-address><ssl-tls-service-profile>portal</ssl-tls-service-profile></portal-config></entry></global-protect-portal>`)
			return
		}
		if path == "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ssl-tls-service-profile" {
			profile := Management
			if action == "get" && d.faults.DriftManagement {
				profile = Portal
			}
			ok(w, "<ssl-tls-service-profile>"+profile+"</ssl-tls-service-profile>")
			return
		}
		if match := objectPath.FindStringSubmatch(path); len(match) == 3 {
			cert, okObject := d.objects[match[1]]
			if !okObject || match[2] != "" && cert.PrivateKey == nil || action == "show" && !d.committed[match[1]] {
				failure(w, 7)
				return
			}
			if action == "show" && d.faults.RunningWrongLeaf && match[1] != Factory {
				cert = d.objects[Factory]
			}
			var pem []byte
			for _, der := range cert.Certificate {
				c, _ := x509.ParseCertificate(der)
				pem = append(pem, pki.EncodeCertificatesPEM(c)...)
			}
			ok(w, "<public-key>"+string(pem)+"</public-key>")
			return
		}
		names := d.candidate[path]
		if action == "show" {
			names = d.running[path]
		}
		if len(names) == 0 {
			failure(w, 7)
			return
		}
		if strings.HasSuffix(path, "/certificate") {
			ok(w, "<certificate>"+names[0]+"</certificate>")
			return
		}
		var members string
		for _, name := range names {
			members += "<member>" + name + "</member>"
		}
		ok(w, "<certificates>"+members+"</certificates>")
	default:
		failure(w, 17)
	}
}

func (d *Double) op(w http.ResponseWriter, cmd string) {
	switch cmd {
	case "<show><config><list><changes/></list></config></show>":
		if d.faults.JournalError {
			failure(w, 17)
			return
		}
		if d.faults.InvalidJournal {
			ok(w, "<journal><entry><path>/config</path></entry></journal>")
			return
		}
		journal := "<journal>"
		if d.faults.ForeignCandidate {
			journal += "<entry><xpath>/config/unrelated</xpath><owner>vernimp</owner><admin-history>vernimp</admin-history></entry>"
		}
		if d.faults.CollidingCandidate {
			journal += "<entry><xpath>" + profiles + "/entry[@name='management']/certificate</xpath><owner>another</owner><admin-history>vernimp, another</admin-history></entry>"
		}
		for path := range d.changed {
			if _, overridden := d.journal[path]; overridden {
				continue
			}
			journal += "<entry><xpath>" + path + "</xpath><owner>vernimp</owner><admin-history>vernimp</admin-history></entry>"
		}
		for path, entry := range d.journal {
			journal += "<entry><xpath>" + path + "</xpath><owner>" + entry.owner + "</owner><admin-history>" + entry.history + "</admin-history></entry>"
		}
		ok(w, journal+"</journal>")
	case "<show><commit-locks/></show>":
		if d.faults.Busy {
			ok(w, `<commit-locks><entry name="another"/></commit-locks>`)
			return
		}
		if d.faults.OwnLock {
			ok(w, `<commit-locks><entry name="vernimp"/></commit-locks>`)
			return
		}
		ok(w, "")
	case "<show><jobs><all/></jobs></show>":
		var history string
		for id := 1; id <= d.commits; id++ {
			if id == d.commits && d.faults.HoldJob {
				history += jobXML(id, "ACT", "PEND")
			} else {
				history += jobXML(id, "FIN", "OK")
			}
		}
		if d.faults.RunningJob {
			history += jobXML(d.commits+1, "ACT", "PEND")
		}
		if d.faults.MultipleJobs {
			history += jobXML(d.commits+1, "FIN", "OK") + jobXML(d.commits+2, "FIN", "OK")
		}
		if d.faults.ContentJob {
			history += `<job><id>900</id><type>WildFire</type><user>system</user><status>ACT</status><result>PEND</result></job>`
		}
		ok(w, history)
	default:
		want := "<show><jobs><id>" + strconv.Itoa(d.commits) + "</id></jobs></show>"
		if d.commits == 0 || cmd != want {
			failure(w, 7)
			return
		}
		d.jobReads++
		if d.faults.HoldJob || d.faults.RunningJob || d.jobReads == 1 && d.faults.AsyncPoll {
			ok(w, jobXML(d.commits, "ACT", "PEND"))
			return
		}
		result := "OK"
		if d.faults.FailedJob {
			result = "FAIL"
		}
		out := jobXML(d.commits, "FIN", result)
		if d.faults.ForeignJob {
			out = strings.Replace(out, "<user>vernimp</user>", "<user>someone</user>", 1)
		}
		ok(w, out)
	}
}

func jobXML(id int, status, result string) string {
	return fmt.Sprintf("<job><id>%d</id><type>Commit</type><user>vernimp</user><status>%s</status><result>%s</result></job>", id, status, result)
}

func (d *Double) commit(w http.ResponseWriter, r *http.Request) {
	d.writes["commit"]++
	if r.PostFormValue("action") != "partial" || r.PostFormValue("cmd") != "<commit><partial><admin><member>vernimp</member></admin></partial></commit>" {
		failure(w, 17)
		return
	}
	if d.faults.NestedLock {
		answer(w, `<response status="error" code="17"><msg><line>Another administrator holds the commit lock</line></msg></response>`)
		return
	}
	d.commits++
	if d.faults.PartialSibling {
		path := profiles + "/entry[@name='" + Gateway + "']/certificate"
		d.running[path] = slices.Clone(d.candidate[path])
		delete(d.changed, path)
		for _, name := range d.running[path] {
			d.committed[name] = true
			delete(d.changed, certificates+"/entry[@name='"+name+"']")
		}
	} else if !d.faults.PartialCommit && !d.faults.FailedJob && !d.faults.HoldJob {
		for path := range d.changed {
			if change, overridden := d.journal[path]; overridden && change.owner != Admin {
				continue
			}
			if value, binding := d.candidate[path]; binding {
				d.running[path] = slices.Clone(value)
			}
			for name := range d.objects {
				if path == certificates+"/entry[@name='"+name+"']" {
					d.committed[name] = true
				}
			}
			delete(d.changed, path)
		}
	}
	if d.faults.ClearPartialJournal {
		for name := range d.objects {
			if d.changed[certificates+"/entry[@name='"+name+"']"] {
				d.committed[name] = true
			}
		}
		clear(d.changed)
	}
	if d.faults.LoseCommit {
		lost(w)
		return
	}
	id := d.commits
	if d.faults.StaleJobID {
		id--
	}
	ok(w, fmt.Sprintf("<job>%d</job>", id))
}
