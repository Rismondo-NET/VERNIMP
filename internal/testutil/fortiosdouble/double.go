// Package fortiosdouble is an in-process fake of the FortiOS endpoints the
// adapter uses, behaving as docs/FORTIOS.md describes a FortiGate on 8.0.3,
// with bearer authentication and real TLS listeners. The IKE SAML port and
// portal share auth-cert. The SP signing selection has no TLS listener. It serves an intermediate only after
// that was imported as a CA certificate. It is a double: what passes against it
// is not evidence about a FortiGate, least of all for the writes, none of which
// has been observed on a device.
//
// What it copies from the device is limited to docs/FORTIOS.md, "Read on the
// device": the URL form cmdb/<path>/<name>[/<entry>] (the dotted form answers
// 405), results as an object for cmdb/user/setting and as a list of one object
// for a single table entry, a list-valued field as [{"name","q_origin_key"}],
// valid_to in Unix seconds, and the members of a currently_using entry. Where a
// value or shape was not observed, the code says UNVERIFIED next to it.
package fortiosdouble

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const (
	// FactoryName is the object selected everywhere before anything is deployed.
	FactoryName = "factory-default"
	// SAMLEntry and InspectionEntry are the table entries that select it.
	SAMLEntry       = "ipsec-azure-saml"
	InspectionEntry = "protecting SSL Server"
	// IdPCert is the identity provider's certificate, which nothing may change.
	IdPCert = "REMOTE_Cert_6"
)

// Listeners.
const (
	Management = "management" // admin-server-cert
	Service    = "service"    // admin-server-cert on a second address
	AuthPortal = "auth"       // user setting auth-cert
	SAML       = "saml"       // IKE SAML listener, also selected by auth-cert
)

// Faults are the injection switches.
type Faults struct {
	Status         int    // answer every API call with this status (401, 403, 429)
	RetryAfter     string // sent with Status
	StaleListeners bool   // import and bind succeed, listeners keep serving the old certificate
	BindFails      bool   // every bind answers 500 and changes nothing
	// BindFailsOn answers 500 for binds whose path contains it.
	BindFailsOn string
	// FailBindsAfter answers 500 for every bind after this many have succeeded
	// (0: never), to fail a restore that follows a delivery.
	FailBindsAfter int
	DropAfterApply bool // apply a change, then close the connection without a response
	LeafOnly       bool // serve the leaf without the intermediate
	// DifferentSNI: the service listener answers with another certificate for
	// another name.
	DifferentSNI bool
	// Broken names a listener that serves an unrelated certificate whenever its
	// binding selects anything but what it selected at the start.
	Broken            string
	ImportNotRecorded bool // import answers success but stores nothing
	CAUnlisted        bool // available-certificates leaves CA certificates out
	// UnknownExpiry leaves valid_from and valid_to out of the certificate list,
	// as if the device did not report them.
	UnknownExpiry bool
	MultiVDOM     bool
}

type object struct {
	name   string
	source string
	tls    tls.Certificate
	leaf   *x509.Certificate
}

type reference struct{ object, path, name, attribute, key string }

// Double is a running fake device.
type Double struct {
	Token       string
	Host        string
	Port        int // management
	ServicePort int
	AuthPort    int
	SAMLPort    int

	mu        sync.Mutex
	objects   []*object
	cas       []*x509.Certificate
	admin     string
	auth      string
	saml      map[string]string
	profiles  map[string][]string
	unmanaged []reference
	served    map[string]*object // what each listener presents
	other     tls.Certificate
	faults    Faults
	serial    string // what the envelope of every answer says the device is
	binds     int    // successful bind requests
	calls     []string
	factory   *x509.Certificate

	authHandshakes int
}

// selfIssued makes a throw-away certificate for names.
func selfIssued(t testing.TB, names ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Real().Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(24 * 365 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// Start launches the fake with a fresh token and a factory certificate selected
// in all four places.
func Start(t testing.TB) *Double {
	t.Helper()
	cert, leaf := selfIssued(t, "127.0.0.1", "fortigate.factory.test")
	other, _ := selfIssued(t, "somewhere-else.test")
	token := make([]byte, 24)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	// A serial that differs between doubles, as it does between devices.
	serial := make([]byte, 6)
	if _, err := rand.Read(serial); err != nil {
		t.Fatal(err)
	}
	d := &Double{Token: "CANARY-token-" + base64.RawURLEncoding.EncodeToString(token), Host: "127.0.0.1", other: other, factory: leaf,
		serial: "FGT60FTK" + strings.ToUpper(hex.EncodeToString(serial))}
	f := &object{name: FactoryName, source: "factory", tls: cert, leaf: leaf}
	d.objects = []*object{f}
	d.admin, d.auth = FactoryName, FactoryName
	d.saml = map[string]string{SAMLEntry: FactoryName}
	d.profiles = map[string][]string{InspectionEntry: {FactoryName}, "certificate-inspection": {}}
	d.served = map[string]*object{Management: f, Service: f, AuthPortal: f, SAML: f}

	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "service") })
	d.Port = d.listen(t, d.api(), Management)
	d.ServicePort = d.listen(t, page, Service)
	d.AuthPort = d.listen(t, page, AuthPortal)
	d.SAMLPort = d.listen(t, page, SAML)
	return d
}

func (d *Double) listen(t testing.TB, h http.Handler, listener string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 10 * time.Second}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		o := d.served[listener]
		if listener == AuthPortal {
			d.authHandshakes++
		}
		broken := d.faults.Broken == listener && o.name != FactoryName
		if broken || (listener == Service && d.faults.DifferentSNI) {
			c := d.other
			return &c, nil
		}
		c := o.tls
		c.Certificate = [][]byte{o.leaf.Raw}
		if !d.faults.LeafOnly {
			c.Certificate = append(c.Certificate, d.issuers(o.leaf)...)
		}
		return &c, nil
	}}
	go func() { _ = srv.Serve(tls.NewListener(l, cfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// issuers walks the imported CA certificates above leaf.
func (d *Double) issuers(leaf *x509.Certificate) [][]byte {
	var out [][]byte
	for range len(d.cas) {
		i := slices.IndexFunc(d.cas, func(c *x509.Certificate) bool { return leaf.CheckSignatureFrom(c) == nil })
		if i < 0 {
			break
		}
		leaf = d.cas[i]
		out = append(out, leaf.Raw)
	}
	return out
}

// follow makes the listeners present what is selected now.
func (d *Double) follow() {
	if d.faults.StaleListeners {
		return
	}
	for listener, name := range map[string]string{Management: d.admin, Service: d.admin, AuthPortal: d.auth, SAML: d.auth} {
		if o := d.find(name); o != nil {
			d.served[listener] = o
		}
	}
}

// Serial is what the device says it is in the envelope of every answer.
func (d *Double) Serial() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.serial
}

// SetSerial makes the device say it is another one, as when another unit takes
// over the address.
func (d *Double) SetSerial(serial string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.serial = serial
}

// InstallAuthCertificate simulates a separate purchase or manual replacement.
func (d *Double) InstallAuthCertificate(t testing.TB, names ...string) *x509.Certificate {
	t.Helper()
	cert, leaf := selfIssued(t, names...)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.auth = "manual"
	d.objects = append(d.objects, &object{name: d.auth, source: "user", tls: cert, leaf: leaf})
	d.follow()
	return leaf
}

// AuthHandshakes counts TLS reads of the service, including pre-write checks.
func (d *Double) AuthHandshakes() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.authHandshakes
}

// SetAuthSelection changes the configuration without reloading the listeners.
func (d *Double) SetAuthSelection(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.auth = name
}

// SetFaults replaces the fault switches.
func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

// FactoryPin is the pin an operator would configure before the first deployment.
func (d *Double) FactoryPin() string { return pki.SPKIFingerprint(d.factory) }

// FactoryCertPEM is the factory certificate, which an operator can name as the
// trusted root of a connection that is verified by roots instead of by pins.
func (d *Double) FactoryCertPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.factory.Raw}))
}

// FactoryFingerprint is the leaf served before anything is deployed.
func (d *Double) FactoryFingerprint() string { return pki.Fingerprint(d.factory) }

// Address returns host:port of the management listener.
func (d *Double) Address() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

// Bound is the object the admin listener is configured with.
func (d *Double) Bound() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.admin
}

// ServedFingerprint is the leaf the management listener presents now.
func (d *Double) ServedFingerprint() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.served[Management].leaf)
}

// Selected returns the object names selected in the four places, in the order
// admin, auth, SAML entry, then the inspection profile's list.
func (d *Double) Selected() (admin, auth, saml string, inspection []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.admin, d.auth, d.saml[SAMLEntry], slices.Clone(d.profiles[InspectionEntry])
}

// ObjectNames lists stored certificate objects.
func (d *Double) ObjectNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, o := range d.objects {
		out = append(out, o.name)
	}
	return out
}

// CAs returns the fingerprints of the imported CA certificates.
func (d *Double) CAs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, c := range d.cas {
		out = append(out, pki.Fingerprint(c))
	}
	return out
}

// AddForeignObject stores a different certificate under name and returns its
// fingerprint.
func (d *Double) AddForeignObject(t testing.TB, name string) string {
	t.Helper()
	cert, leaf := selfIssued(t, "foreign.test")
	d.mu.Lock()
	defer d.mu.Unlock()
	d.objects = append(d.objects, &object{name: name, source: "user", tls: cert, leaf: leaf})
	return pki.Fingerprint(leaf)
}

// SetInspectionCerts sets the list of the inspection profile.
func (d *Double) SetInspectionCerts(names ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.profiles[InspectionEntry] = slices.Clone(names)
}

// AddSAMLEntry adds a further SAML server entry selecting objectName.
func (d *Double) AddSAMLEntry(entry, objectName string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.saml[entry] = objectName
}

// SAMLCert returns what a SAML entry selects.
func (d *Double) SAMLCert(entry string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.saml[entry]
}

// AddUnmanagedReference makes object/usage report a use the adapter has no
// binding kind for.
func (d *Double) AddUnmanagedReference(objectName, path, name, attribute, key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.unmanaged = append(d.unmanaged, reference{objectName, path, name, attribute, key})
}

// Calls counts API requests (including rejected ones) whose "METHOD path"
// starts with prefix ("" = all).
func (d *Double) Calls(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// Prefixes for Calls.
const (
	CallImport   = "POST /api/v2/monitor/vpn-certificate/local/import"
	CallCAImport = "POST /api/v2/monitor/vpn-certificate/ca/import"
	CallBind     = "PUT /api/v2/cmdb/system/global"
	CallAnyBind  = "PUT "
	CallDelete   = "DELETE "
)

// CallsList returns every request in order.
func (d *Double) CallsList() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.calls)
}

// Writes returns the requests other than reads, in order.
func (d *Double) Writes() []string {
	var out []string
	for _, c := range d.CallsList() {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	return out
}

func (d *Double) find(name string) *object {
	for _, o := range d.objects {
		if o.name == name {
			return o
		}
	}
	return nil
}

func reply(w http.ResponseWriter, status int, results any) {
	body := map[string]any{"status": "success", "http_status": status, "vdom": "root", "version": "v8.0.3", "build": 253}
	if status != http.StatusOK {
		body["status"] = "error"
	}
	if results != nil {
		body["results"] = results
	}
	send(w, status, body)
}

func refuse(w http.ResponseWriter, code int) {
	send(w, http.StatusInternalServerError, map[string]any{"status": "error", "http_status": http.StatusInternalServerError, "error": code})
}

// serialHeader carries the serial from the handler that knows it to send, which
// moves it into the envelope; it is never sent.
const serialHeader = "X-Double-Serial"

func send(w http.ResponseWriter, status int, body any) {
	if m, ok := body.(map[string]any); ok {
		if serial := w.Header().Get(serialHeader); serial != "" {
			m["serial"] = serial
		}
	}
	w.Header().Del(serialHeader)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// fields applies ?format=a|b.
func fields(r *http.Request, entry map[string]any) map[string]any {
	format := r.URL.Query().Get("format")
	if format == "" {
		return entry
	}
	out := map[string]any{}
	for _, f := range strings.Split(format, "|") {
		if v, ok := entry[f]; ok {
			out[f] = v
		}
	}
	return out
}

func names(list []string) []map[string]string {
	out := []map[string]string{}
	for _, n := range list {
		out = append(out, map[string]string{"name": n, "q_origin_key": n})
	}
	return out
}

func colonHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func monitorEntry(name, source, kind string, c *x509.Certificate, references int) map[string]any {
	return map[string]any{"name": name, "source": source, "type": kind, "status": "valid",
		"valid_from": c.NotBefore.Unix(), "valid_to": c.NotAfter.Unix(), "key_type": c.PublicKeyAlgorithm.String(),
		"subject": c.Subject.String(), "issuer": c.Issuer.String(), "serial_number": c.SerialNumber.Text(16),
		"q_ref": references, "fingerprint": colonHex(c.Raw)}
}

// using lists the references to an object. As observed on the device, the
// admin certificate selection is not among them, an entry has the members path,
// name, mkey, attribute and table_type, and the SAML entry reports the attribute
// "name" where the field is "cert".
//
// UNVERIFIED: the values of mkey for a table entry (only "" for user/setting
// was seen: the entry name is a guess) and of table_type (the member exists, its
// values were not recorded: it is left empty), and that the inspection profile
// is reported with mkey set to the profile name.
func (d *Double) using(name string) []map[string]any {
	out := []map[string]any{}
	add := func(path, table, attribute, key string) {
		out = append(out, map[string]any{"path": path, "name": table, "attribute": attribute, "mkey": key, "table_type": ""})
	}
	if d.auth == name {
		add("user", "setting", "auth-cert", "")
	}
	for entry, cert := range d.saml {
		if cert == name {
			add("user", "saml", "name", entry)
		}
	}
	for entry, certs := range d.profiles {
		if slices.Contains(certs, name) {
			add("firewall", "ssl-ssh-profile", "server-cert", entry)
		}
	}
	for _, r := range d.unmanaged {
		if r.object == name {
			add(r.path, r.name, r.attribute, r.key)
		}
	}
	return out
}

func (d *Double) api() http.Handler {
	mux := http.NewServeMux()
	get := func(pattern string, f func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc("GET /api/v2/"+pattern, func(w http.ResponseWriter, r *http.Request) {
			d.mu.Lock()
			defer d.mu.Unlock()
			f(w, r)
		})
	}
	mux.HandleFunc("DELETE /api/v2/cmdb/vpn.certificate/local/{name}", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		name := r.PathValue("name")
		for i, o := range d.objects {
			if o.name == name && o.source == "user" && name != d.admin && len(d.using(name)) == 0 {
				d.objects = slices.Delete(d.objects, i, i+1)
				d.answer(w)
				return
			}
		}
		reply(w, http.StatusConflict, nil)
	})
	// The settings are listed, the certificate itself comes back empty.
	get("cmdb/vpn.certificate/local", func(w http.ResponseWriter, r *http.Request) {
		out := []map[string]any{}
		for _, o := range d.objects {
			out = append(out, fields(r, map[string]any{"name": o.name, "certificate": "", "source": o.source}))
		}
		reply(w, http.StatusOK, out)
	})
	get("monitor/system/available-certificates", func(w http.ResponseWriter, r *http.Request) {
		out := []map[string]any{}
		for _, o := range d.objects {
			refs := len(d.using(o.name))
			if d.admin == o.name {
				refs++
			}
			e := monitorEntry(o.name, o.source, "local-cer", o.leaf, refs)
			if d.faults.UnknownExpiry {
				delete(e, "valid_to")
				delete(e, "valid_from")
			}
			out = append(out, e)
		}
		// Like FortiOS 8.0.3 (observed 2026-12-10): CA certificates only with with_ca=1.
		if !d.faults.CAUnlisted && r.URL.Query().Get("with_ca") == "1" {
			for i, c := range d.cas {
				out = append(out, monitorEntry("CA_Cert_"+strconv.Itoa(i+1), "user", "remote-ca", c, 0))
			}
		}
		reply(w, http.StatusOK, out)
	})
	get("monitor/system/object/usage", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("q_path") != "vpn.certificate" || q.Get("q_name") != "local" || d.find(q.Get("mkey")) == nil {
			reply(w, http.StatusNotFound, nil)
			return
		}
		reply(w, http.StatusOK, map[string]any{"currently_using": d.using(q.Get("mkey")), "can_use": []any{}})
	})
	get("cmdb/system/global", func(w http.ResponseWriter, r *http.Request) {
		mode := "no-vdom"
		if d.faults.MultiVDOM {
			mode = "multi-vdom"
		}
		reply(w, http.StatusOK, fields(r, map[string]any{"vdom-mode": mode, "admin-server-cert": d.admin, "hostname": "double", "admin-sport": 8443}))
	})
	get("cmdb/user/setting", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusOK, fields(r, map[string]any{"auth-cert": d.auth, "auth-secure-http": "enable"}))
	})
	samlEntry := func(r *http.Request, name string) map[string]any {
		return fields(r, map[string]any{"name": name, "cert": d.saml[name], "idp-cert": IdPCert, "digest-method": "sha1"})
	}
	profileEntry := func(r *http.Request, name string) map[string]any {
		return fields(r, map[string]any{"name": name, "server-cert": names(d.profiles[name]), "comment": "double"})
	}
	table := func(path string, keys func() []string, entry func(*http.Request, string) map[string]any) {
		get("cmdb/"+path, func(w http.ResponseWriter, r *http.Request) {
			all := keys()
			slices.Sort(all)
			out := []map[string]any{}
			for _, k := range all {
				out = append(out, entry(r, k))
			}
			reply(w, http.StatusOK, out)
		})
		get("cmdb/"+path+"/{entry}", func(w http.ResponseWriter, r *http.Request) {
			if !slices.Contains(keys(), r.PathValue("entry")) {
				reply(w, http.StatusNotFound, nil)
				return
			}
			reply(w, http.StatusOK, []map[string]any{entry(r, r.PathValue("entry"))})
		})
	}
	table("user/saml", func() []string { return keysOf(d.saml) }, samlEntry)
	table("firewall/ssl-ssh-profile", func() []string { return keysOf(d.profiles) }, profileEntry)
	// Observed: the dotted form of a table path answers 405 (a GET was made). The
	// double answers it for every method. UNVERIFIED: system.global, vpn.* and
	// every other dotted form, which are left to the mux (404), except that
	// vpn.certificate/local is served because it was read.
	for _, dotted := range []string{"user.setting", "user.saml", "firewall.ssl-ssh-profile"} {
		refuse := func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusMethodNotAllowed, nil) }
		mux.HandleFunc("/api/v2/cmdb/"+dotted, refuse)
		mux.HandleFunc("/api/v2/cmdb/"+dotted+"/", refuse)
	}

	mux.HandleFunc("POST /api/v2/monitor/vpn-certificate/local/import", d.importCert)
	mux.HandleFunc("POST /api/v2/monitor/vpn-certificate/ca/import", d.importCA)
	mux.HandleFunc("PUT /api/v2/cmdb/system/global", d.bind("admin-server-cert", func(value string, _ []string, _ string) bool {
		d.admin = value
		return true
	}))
	mux.HandleFunc("PUT /api/v2/cmdb/user/setting", d.bind("auth-cert", func(value string, _ []string, _ string) bool {
		d.auth = value
		return true
	}))
	mux.HandleFunc("PUT /api/v2/cmdb/user/saml/{entry}", d.bind("cert", func(value string, _ []string, entry string) bool {
		if _, ok := d.saml[entry]; !ok {
			return false
		}
		d.saml[entry] = value
		return true
	}))
	mux.HandleFunc("PUT /api/v2/cmdb/firewall/ssl-ssh-profile/{entry}", d.bind("server-cert", func(_ string, list []string, entry string) bool {
		if _, ok := d.profiles[entry]; !ok || len(list) == 0 {
			return false
		}
		d.profiles[entry] = list
		return true
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.calls = append(d.calls, r.Method+" "+r.URL.Path)
		f := d.faults
		w.Header().Set(serialHeader, d.serial)
		d.mu.Unlock()
		if f.Status != 0 {
			if f.RetryAfter != "" {
				w.Header().Set("Retry-After", f.RetryAfter)
			}
			reply(w, f.Status, nil)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+d.Token {
			reply(w, http.StatusUnauthorized, nil)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// answer ends a change that was applied.
func (d *Double) answer(w http.ResponseWriter) {
	if d.faults.DropAfterApply {
		panic(http.ErrAbortHandler)
	}
	reply(w, http.StatusOK, nil)
}

func (d *Double) importCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Type           string `json:"type"`
		CertName       string `json:"certname"`
		FileContent    string `json:"file_content"`
		KeyFileContent string `json:"key_file_content"`
		Scope          string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Type != "regular" || body.CertName == "" || body.Scope != "global" {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	certPEM, err1 := base64.StdEncoding.DecodeString(body.FileContent)
	keyPEM, err2 := base64.StdEncoding.DecodeString(body.KeyFileContent)
	pair, err3 := tls.X509KeyPair(certPEM, keyPEM)
	if err1 != nil || err2 != nil || err3 != nil {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	pair.Leaf = leaf
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.find(body.CertName) != nil {
		reply(w, http.StatusInternalServerError, nil)
		return
	}
	// The device does not take the intermediate from the chain sent here.
	if !d.faults.ImportNotRecorded {
		d.objects = append(d.objects, &object{name: body.CertName, source: "user", tls: pair, leaf: leaf})
	}
	d.answer(w)
}

func (d *Double) importCA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ImportMethod string `json:"import_method"`
		Scope        string `json:"scope"`
		FileContent  string `json:"file_content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ImportMethod != "file" || body.Scope != "global" {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	data, err := base64.StdEncoding.DecodeString(body.FileContent)
	block, rest := pem.Decode(data)
	if err != nil || block == nil || len(bytes.TrimSpace(rest)) != 0 {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if slices.ContainsFunc(d.cas, cert.Equal) {
		refuse(w, -328)
		return
	}
	d.cas = append(d.cas, cert)
	d.answer(w)
}

// bind handles the PUT of one CMDB field. set applies it and reports whether
// the entry exists.
func (d *Double) bind(field string, set func(value string, list []string, entry string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 || body[field] == nil {
			reply(w, http.StatusBadRequest, nil)
			return
		}
		var value string
		var list []string
		var refs []struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(body[field], &refs) == nil {
			for _, ref := range refs {
				list = append(list, ref.Name)
			}
		} else if json.Unmarshal(body[field], &value) != nil {
			reply(w, http.StatusBadRequest, nil)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.faults.BindFails || (d.faults.BindFailsOn != "" && strings.Contains(r.URL.Path, d.faults.BindFailsOn)) ||
			(d.faults.FailBindsAfter > 0 && d.binds >= d.faults.FailBindsAfter) {
			reply(w, http.StatusInternalServerError, nil)
			return
		}
		wanted := list
		if value != "" {
			wanted = []string{value}
		}
		for _, name := range wanted {
			if d.find(name) == nil {
				reply(w, http.StatusBadRequest, nil)
				return
			}
		}
		if len(wanted) == 0 || !set(value, list, r.PathValue("entry")) {
			reply(w, http.StatusNotFound, nil)
			return
		}
		d.binds++
		d.follow()
		d.answer(w)
	}
}
