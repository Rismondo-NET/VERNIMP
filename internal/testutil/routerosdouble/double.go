// Package routerosdouble is a loopback double of a MikroTik RouterOS 7 router:
// the parts of its REST API that manual.mikrotik.com documents for
// certificates, files and services, and the TLS listeners www-ssl and api-ssl.
// It was written from the manual. File IDs, imports, missing menus and rights,
// the time zone and the removal of a certificate in use follow what a RouterOS
// 7.24.8 answered.
package routerosdouble

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"maps"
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

// Faults changes how the double reacts to later requests.
type Faults struct {
	// The change happens, the answer does not arrive. Each happens once.
	LostFile, LostImport, LostSelection, LostDelete bool
	// SessionClosed answers the next selection as after 60 seconds: 400, not
	// carried out.
	SessionClosed bool
	// RefuseImport imports nothing: the counts are zero and the file stays.
	RefuseImport bool
	// KeepFiles refuses to delete a file.
	KeepFiles bool
	// KeepFilesAfter does so once this many files were deleted.
	KeepFilesAfter int
	// Policies are missing from the group of the user.
	NoAPI, NoWrite, NoFTP bool
	RESTOff               bool
	// KeepServing: a selection of www-ssl does not reach the listener.
	KeepServing bool
	// Outage: TLS handshakes fail for this long after a selection of www-ssl.
	Outage time.Duration
	// FailMenu answers this menu with a server error, NotFoundMenu with 404 and
	// NullMenu with null. NullRecord is a list with null, NullValue a record
	// with a certificate of null.
	FailMenu, NotFoundMenu, NullMenu, NullRecord, NullValue string
}

// Counts records what the double was asked to do.
type Counts struct{ Files, Imports, Selects, Deletes, Outages int }

type Certificate struct {
	ID, Name string
	Leaf     *x509.Certificate
	Key      any
	Trusted  bool
	NoExport bool
}

type Double struct {
	Host       string
	Port       int // www-ssl
	APIPort    int // api-ssl
	Credential string
	Serial     string

	clk     clock.Clock
	mu      sync.Mutex
	version string
	before  func(method, path string)
	zone    *time.Location
	nextID  int
	certs   []*Certificate
	files   map[string]string // name -> contents
	fileIDs map[string]string // id -> name
	// services in the order of the menu; values as the API sends them.
	services []map[string]string
	sstp     map[string]string
	menus    map[string][]map[string]string // set by SetMenu
	served   *Certificate
	faults   Faults
	counts   Counts
	until    time.Time
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	d := &Double{Host: "127.0.0.1", Credential: "vernimp:" + randomHex(t, 16), Serial: strings.ToUpper(randomHex(t, 6)), clk: clk,
		version: "7.24.8 (stable)", zone: time.FixedZone("", 9*60*60), nextID: 1, files: map[string]string{}, fileIDs: map[string]string{}}
	leaf, key := generated(t, clk)
	factory := d.add(&Certificate{Name: "webfig", Leaf: leaf, Key: key})
	d.served = factory
	web, api := listen(t, d.Host), listen(t, d.Host)
	d.Port, d.APIPort = web.Addr().(*net.TCPAddr).Port, api.Addr().(*net.TCPAddr).Port
	service := func(name string, port int, more map[string]string) {
		row := map[string]string{".id": "*" + strconv.FormatInt(int64(len(d.services)+1), 16), "name": name, "port": strconv.Itoa(port), "disabled": "false", "invalid": "false", "dynamic": "false"}
		maps.Copy(row, more)
		d.services = append(d.services, row)
	}
	service("ssh", 22, nil)
	service("www-ssl", d.Port, map[string]string{"certificate": factory.Name})
	service("api-ssl", d.APIPort, map[string]string{"certificate": "none"})
	service("reverse-proxy", 443, map[string]string{"certificate": "none", "disabled": "true"})
	// An established connection is listed under the name of its service.
	service("www-ssl", d.Port, map[string]string{"dynamic": "true", "connection": "true"})
	d.sstp = map[string]string{"enabled": "false", "port": "443", "certificate": "none"}
	srv := &http.Server{Handler: http.HandlerFunc(d.handle), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(web, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.webCertificate}))
	}()
	apiSrv := &http.Server{Handler: http.NotFoundHandler(), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = apiSrv.Serve(tls.NewListener(api, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.apiCertificate}))
	}()
	t.Cleanup(func() { _ = srv.Close(); _ = apiSrv.Close() })
	return d
}

func listen(t testing.TB, host string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func randomHex(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func generated(t testing.TB, clk clock.Clock) (*x509.Certificate, any) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "router.example.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"router.example.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 365 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, key
}

func (d *Double) id() string {
	id := "*" + strings.ToUpper(strconv.FormatInt(int64(d.nextID), 16))
	d.nextID++
	return id
}

// fileID has two asterisks, letters and digits, unlike the ID of a record. It
// grows with the name: a real router gave 57 characters for one of 36.
func fileID(name string) string {
	b := make([]byte, 3*(len(name)/3+2)) // without padding
	_, _ = rand.Read(b)
	return "**" + strings.NewReplacer("+", "x", "/", "y").Replace(base64.StdEncoding.EncodeToString(b))
}

func (d *Double) add(c *Certificate) *Certificate {
	c.ID = d.id()
	d.certs = append(d.certs, c)
	return c
}

func (d *Double) find(name string) *Certificate {
	for _, c := range d.certs {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (d *Double) service(name string) map[string]string {
	for _, s := range d.services {
		if s["name"] == name && s["dynamic"] != "true" {
			return s
		}
	}
	return nil
}

// presented is the certificate with the intermediates the store holds, which
// 7.19 sends also if they are not trusted.
func (d *Double) presented(c *Certificate) *tls.Certificate {
	out := &tls.Certificate{Certificate: [][]byte{c.Leaf.Raw}, PrivateKey: c.Key, Leaf: c.Leaf}
	for at, depth := c.Leaf, 0; depth < 5; depth++ {
		i := slices.IndexFunc(d.certs, func(o *Certificate) bool {
			return o.Leaf.IsCA && !o.Leaf.Equal(at) && at.CheckSignatureFrom(o.Leaf) == nil
		})
		if i < 0 {
			break
		}
		at = d.certs[i].Leaf
		out.Certificate = append(out.Certificate, at.Raw)
	}
	return out
}

func (d *Double) webCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.clk.Now().Before(d.until) {
		d.counts.Outages++
		return nil, errors.New("web server is restarting")
	}
	return d.presented(d.served), nil
}

func (d *Double) apiCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c := d.find(d.service("api-ssl")["certificate"]); c != nil {
		return d.presented(c), nil
	}
	return nil, errors.New("only anonymous ciphers without a certificate")
}

func (d *Double) Address() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

// CurrentPin and CurrentFingerprint describe what www-ssl presents now.
func (d *Double) CurrentPin() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.SPKIFingerprint(d.served.Leaf)
}

func (d *Double) CurrentFingerprint() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.served.Leaf)
}

// Selected is the certificate setting of a static service.
func (d *Double) Selected(service string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if service == "sstp-server" {
		return d.sstp["certificate"]
	}
	return d.service(service)["certificate"]
}

// SetService changes a setting of a static service as an administrator would.
func (d *Double) SetService(name, setting, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if name == "sstp-server" {
		d.sstp[setting] = value
		return
	}
	d.service(name)[setting] = value
}

// SetMenu gives the router a menu with these records, as an installed package
// and an administrator would.
func (d *Double) SetMenu(menu string, records ...map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.menus == nil {
		d.menus = map[string][]map[string]string{}
	}
	d.menus[menu] = records
}

func (d *Double) SetVersion(v string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.version = v
}

// Certificates returns the certificate store.
func (d *Double) Certificates() []Certificate {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Certificate, len(d.certs))
	for i, c := range d.certs {
		out[i] = *c
	}
	return out
}

// Put stores a certificate as if an administrator had imported it.
func (d *Double) Put(name string, leaf *x509.Certificate, key any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.add(&Certificate{Name: name, Leaf: leaf, Key: key, Trusted: true})
}

// Replace puts another certificate under a name, as an administrator would.
func (d *Double) Replace(name string, leaf *x509.Certificate, key any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.find(name)
	c.Leaf, c.Key = leaf, key
}

// Reinstall removes a certificate and imports the same one again under
// its name. It gets a new ID.
func (d *Double) Reinstall(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := *d.find(name)
	d.certs = slices.DeleteFunc(d.certs, func(o *Certificate) bool { return o.Name == name })
	d.add(&c)
}

// Rename changes the name of a certificate, as an administrator would.
func (d *Double) Rename(name, to string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.find(name).Name = to
}

// OmitSetting leaves a setting out of what a static service, or the SSTP
// server, says.
func (d *Double) OmitSetting(service, setting string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if service == "sstp-server" {
		delete(d.sstp, setting)
		return
	}
	delete(d.service(service), setting)
}

// Before runs do ahead of every request, for a change by someone else at a known
// moment. do may use the double.
func (d *Double) Before(do func(method, path string)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.before = do
}

// SetZone sets the offset from UTC, like +09:00. "" makes it unreadable.
func (d *Double) SetZone(offset string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.zone = nil
	if at, err := time.Parse("-07:00", offset); err == nil {
		d.zone = at.Location()
	}
}

// PutFile leaves a file on the router. File returns the contents of one.
func (d *Double) PutFile(name, contents string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files[name], d.fileIDs[fileID(name)] = contents, name
}

func (d *Double) File(name string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.files[name]
}

// Files returns the names of the files on the router.
func (d *Double) Files() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Sorted(maps.Keys(d.files))
}

func (d *Double) Counts() Counts {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counts
}

func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

type refusal struct {
	status int
	detail string
}

var (
	noRight   = refusal{http.StatusInternalServerError, "not enough permissions (9)"}
	noRecord  = refusal{http.StatusNotFound, ""}
	noMatch   = refusal{http.StatusBadRequest, "input does not match any value of certificate"}
	fileThere = refusal{http.StatusBadRequest, "failure: file already exists"}
	badValue  = refusal{http.StatusBadRequest, "failure: invalid value"}
	unknown   = refusal{http.StatusBadRequest, "unknown parameter"}
)

// noMenu names the last part of the path, as the router does.
func noMenu(path string) *refusal {
	return &refusal{http.StatusBadRequest, "no such command or directory (" + path[strings.LastIndex(path, "/")+1:] + ")"}
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	before := d.before
	d.mu.Unlock()
	if before != nil {
		before(r.Method, strings.TrimPrefix(r.URL.Path, "/rest"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	path, ok := strings.CutPrefix(r.URL.Path, "/rest")
	if !ok || d.faults.RESTOff {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html>Forbidden</html>")
		return
	}
	user, password, _ := r.BasicAuth()
	if user+":"+password != d.Credential {
		reply(w, http.StatusUnauthorized, map[string]any{"error": 401, "message": "Unauthorized"})
		return
	}
	if d.faults.NoAPI {
		refuse(w, refusal{http.StatusInternalServerError, "std failure: not allowed (9)"})
		return
	}
	// The router does not decode an encoded asterisk.
	if strings.Contains(strings.ToUpper(r.URL.EscapedPath()), "%2A") {
		refuse(w, refusal{http.StatusBadRequest, "no such command prefix"})
		return
	}
	body := map[string]string{}
	if r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodPost {
		if r.Header.Get("Content-Type") != "application/json" {
			reply(w, http.StatusUnsupportedMediaType, map[string]any{"error": 415, "message": "Unsupported Media Type"})
			return
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			refuse(w, refusal{http.StatusBadRequest, "invalid json"})
			return
		}
	}
	if d.faults.FailMenu != "" && path == d.faults.FailMenu {
		refuse(w, refusal{http.StatusInternalServerError, "std failure: timeout (13)"})
		return
	}
	switch path {
	case d.faults.NotFoundMenu:
		refuse(w, noRecord)
		return
	case d.faults.NullMenu:
		reply(w, http.StatusOK, nil)
		return
	case d.faults.NullRecord:
		reply(w, http.StatusOK, []any{nil})
		return
	case d.faults.NullValue:
		reply(w, http.StatusOK, []any{map[string]any{".id": "*1", "name": "api-ssl", "certificate": nil, "port": "8729"}})
		return
	}
	menu, id := path, ""
	if i := strings.LastIndex(path, "/*"); i >= 0 {
		menu, id = path[:i], path[i+1:]
	}
	var answer any
	status, lost := http.StatusOK, false
	var no *refusal
	switch {
	case r.Method == http.MethodGet && id == "":
		answer, no = d.print(menu, r)
	case r.Method == http.MethodPut && menu == "/file" && id == "":
		status = http.StatusCreated
		answer, no = d.addFile(body)
		lost = take(&d.faults.LostFile, no)
	case r.Method == http.MethodPost && path == "/certificate/import":
		answer, lost, no = d.importFile(body)
	case r.Method == http.MethodPatch && menu == "/ip/service":
		answer, lost, no = d.selectAt(id, body)
	case r.Method == http.MethodPost && path == "/interface/sstp-server/server/set":
		answer, no = []any{}, d.set(d.sstp, body)
		lost = take(&d.faults.LostSelection, no)
	case r.Method == http.MethodDelete && menu == "/file":
		status = http.StatusNoContent
		no = d.removeFile(id)
	case r.Method == http.MethodDelete && menu == "/certificate":
		status = http.StatusNoContent
		no = d.removeCertificate(id)
		lost = take(&d.faults.LostDelete, no)
	default:
		no = noMenu(menu)
	}
	switch {
	case no != nil:
		refuse(w, *no)
	case lost:
		panic(http.ErrAbortHandler) // the connection closes without an answer
	case status == http.StatusNoContent:
		w.WriteHeader(status)
	default:
		reply(w, status, answer)
	}
}

func take(fault *bool, no *refusal) bool {
	hit := *fault && no == nil
	if hit {
		*fault = false
	}
	return hit
}

func (d *Double) print(menu string, r *http.Request) (any, *refusal) {
	q := r.URL.Query()
	var properties []string
	if q.Has(".proplist") {
		properties = strings.Split(q.Get(".proplist"), ",")
	}
	q.Del(".proplist")
	object := func(row map[string]string) (any, *refusal) { return project(row, properties, false), nil }
	var rows []map[string]string
	switch menu {
	case "/system/resource":
		return object(map[string]string{"version": d.version, "board-name": "double"})
	case "/system/clock":
		if d.zone == nil {
			return object(map[string]string{"gmt-offset": "unknown"})
		}
		return object(map[string]string{"gmt-offset": d.clk.Now().In(d.zone).Format("-07:00"), "dst-active": "false"})
	case "/system/routerboard":
		return object(map[string]string{"routerboard": "true", "serial-number": d.Serial, "model": "double"})
	case "/interface/sstp-server/server":
		return object(d.sstp)
	case "/ip/service":
		rows = d.services
	case "/file":
		for id, name := range d.fileIDs {
			rows = append(rows, map[string]string{".id": id, "name": name, "contents": d.files[name]})
		}
	case "/certificate":
		for _, c := range d.certs {
			rows = append(rows, d.row(c))
		}
	default:
		var exists bool
		if rows, exists = d.menus[menu]; !exists {
			return nil, noMenu(menu)
		}
	}
	out := []map[string]string{}
	for _, row := range rows {
		matches := true
		for name := range q {
			matches = matches && row[name] == q.Get(name)
		}
		if matches {
			out = append(out, project(row, properties, true))
		}
	}
	return out, nil
}

func project(row map[string]string, properties []string, id bool) map[string]string {
	if properties == nil {
		return row
	}
	out := map[string]string{}
	for name, value := range row {
		if slices.Contains(properties, name) || id && name == ".id" {
			out[name] = value
		}
	}
	return out
}

func (d *Double) row(c *Certificate) map[string]string {
	names := make([]string, 0, len(c.Leaf.DNSNames)+len(c.Leaf.IPAddresses))
	for _, n := range c.Leaf.DNSNames {
		names = append(names, "DNS:"+n)
	}
	for _, ip := range c.Leaf.IPAddresses {
		names = append(names, "IP:"+ip.String())
	}
	return map[string]string{".id": c.ID, "name": c.Name, "common-name": c.Leaf.Subject.CommonName, "fingerprint": pki.Fingerprint(c.Leaf),
		"subject-alt-name": strings.Join(names, ","), "invalid-after": c.Leaf.NotAfter.In(cmp.Or(d.zone, time.UTC)).Format(time.DateTime),
		"private-key": strconv.FormatBool(c.Key != nil), "trusted": strconv.FormatBool(c.Trusted)}
}

func (d *Double) addFile(body map[string]string) (any, *refusal) {
	if d.faults.NoWrite || d.faults.NoFTP {
		return nil, &noRight
	}
	for name := range body {
		if name != "name" && name != "contents" {
			return nil, &unknown
		}
	}
	name := body["name"]
	if _, exists := d.files[name]; exists {
		return nil, &fileThere
	}
	if name == "" || len(body["contents"]) >= 60<<10 {
		return nil, &badValue
	}
	d.counts.Files++
	id := fileID(name)
	d.files[name], d.fileIDs[id] = body["contents"], name
	return map[string]string{".id": id, "name": name}, nil
}

func (d *Double) dropFile(name string) {
	delete(d.files, name)
	maps.DeleteFunc(d.fileIDs, func(_, n string) bool { return n == name })
}

func (d *Double) importFile(body map[string]string) (any, bool, *refusal) {
	if d.faults.NoWrite || d.faults.NoFTP {
		return nil, false, &noRight
	}
	for name := range body {
		if !slices.Contains([]string{"file-name", "name", "passphrase", "trusted", "no-key-export"}, name) {
			return nil, false, &unknown
		}
	}
	contents, exists := d.files[body["file-name"]]
	if !exists {
		return nil, false, &badValue
	}
	counts := func(certificates, keys, files string) any {
		return []map[string]string{{"certificates-imported": certificates, "private-keys-imported": keys, "files-imported": files, "decryption-failures": "0", "keys-with-no-certificate": "0"}}
	}
	// Whatever it cannot use, a wrong password included, imports nothing. Only
	// the zeros say so, and the file stays.
	leaf, key, ok := read(contents, body["passphrase"])
	if !ok || d.faults.RefuseImport {
		return counts("0", "0", "0"), false, nil
	}
	if d.find(body["name"]) != nil {
		return nil, false, &badValue
	}
	d.counts.Imports++
	d.dropFile(body["file-name"])
	keys := "0"
	if key != nil {
		keys = "1"
	}
	// A second certificate with a key that is there already is counted but
	// gets no entry.
	if key == nil || !slices.ContainsFunc(d.certs, func(c *Certificate) bool {
		return c.Key != nil && pki.SPKIFingerprint(c.Leaf) == pki.SPKIFingerprint(leaf)
	}) {
		// An imported certificate is trusted unless the command says no.
		d.add(&Certificate{Name: body["name"], Leaf: leaf, Key: key, Trusted: body["trusted"] != "no", NoExport: body["no-key-export"] == "yes"})
	}
	return counts("1", keys, "1"), take(&d.faults.LostImport, nil), nil
}

// read takes one certificate and, if there is one, its key, plain or with the
// traditional PEM encryption.
func read(contents, passphrase string) (leaf *x509.Certificate, key any, ok bool) {
	var plain []byte
	for rest := []byte(contents); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil || leaf != nil {
				return nil, nil, false
			}
			leaf = c
			continue
		}
		der := block.Bytes
		if x509.IsEncryptedPEMBlock(block) {
			var err error
			if der, err = x509.DecryptPEMBlock(block, []byte(passphrase)); err != nil {
				return nil, nil, false
			}
		}
		plain = pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: der})
	}
	if leaf == nil {
		return nil, nil, false
	}
	if plain == nil {
		return leaf, nil, true
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), plain)
	return leaf, pair.PrivateKey, err == nil
}

// set changes the certificate setting of one listener.
func (d *Double) set(row, body map[string]string) *refusal {
	if d.faults.NoWrite {
		return &noRight
	}
	name, ok := body["certificate"]
	if !ok || len(body) != 1 {
		return &unknown
	}
	if name != "none" && d.find(name) == nil {
		return &noMatch
	}
	d.counts.Selects++
	row["certificate"] = name
	return nil
}

func (d *Double) selectAt(id string, body map[string]string) (any, bool, *refusal) {
	i := slices.IndexFunc(d.services, func(s map[string]string) bool { return s[".id"] == id })
	if i < 0 {
		return nil, false, &noRecord
	}
	if d.faults.SessionClosed {
		d.faults.SessionClosed = false
		return nil, false, &refusal{http.StatusBadRequest, "Session closed"}
	}
	if d.faults.NoWrite {
		return nil, false, &noRight
	}
	row := d.services[i]
	if no := d.set(row, body); no != nil {
		return nil, false, no
	}
	if row["name"] == "www-ssl" && !d.faults.KeepServing {
		if c := d.find(row["certificate"]); c != nil && c.Key != nil {
			d.served = c
		}
		d.until = d.clk.Now().Add(d.faults.Outage)
	}
	return row, take(&d.faults.LostSelection, nil), nil
}

// removeCertificate also removes one that is in use, as the router does. The
// services that used it then show its ID.
func (d *Double) removeCertificate(id string) *refusal {
	if d.faults.NoWrite {
		return &noRight
	}
	i := slices.IndexFunc(d.certs, func(c *Certificate) bool { return c.ID == id })
	if i < 0 {
		return &noRecord
	}
	d.counts.Deletes++
	for _, row := range append(slices.Clone(d.services), d.sstp) {
		if row["certificate"] == d.certs[i].Name {
			row["certificate"] = id
		}
	}
	d.certs = slices.Delete(d.certs, i, i+1)
	return nil
}

func (d *Double) removeFile(id string) *refusal {
	if d.faults.NoWrite {
		return &noRight
	}
	if left := d.faults.KeepFilesAfter; left > 0 {
		d.faults.KeepFilesAfter, d.faults.KeepFiles = left-1, left == 1
	} else if d.faults.KeepFiles {
		return &refusal{http.StatusInternalServerError, "failure: cannot remove file"}
	}
	name, ok := d.fileIDs[id]
	if !ok {
		return &noRecord
	}
	d.dropFile(name)
	return nil
}

func refuse(w http.ResponseWriter, r refusal) {
	out := map[string]any{"error": r.status, "message": http.StatusText(r.status)}
	if r.detail != "" {
		out["detail"] = r.detail
	}
	reply(w, r.status, out)
}

func reply(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}
