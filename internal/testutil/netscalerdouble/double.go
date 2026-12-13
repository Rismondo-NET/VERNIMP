package netscalerdouble

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const Site = "site-certkey"
const dir = "/nsconfig/ssl"

type Faults struct {
	RejectAuth, Busy, RejectKey, LoseUpload, LoseUpdate, LoseLink, LoseSave, NoSaveEvidence, NoIdentity, ManagementReference, RejectCA bool
	ObjectEnvelope, OtherReference, ExtraReference, IssuerChangesAfterUpdate                                                           bool
	DropUpload, DirectoryContents, OtherReferenceAfterLink, RemoveReference, NoReferences                                              bool
}
type file struct {
	Name     string `json:"filename"`
	Location string `json:"filelocation"`
	Encoding string `json:"fileencoding"`
	Content  string `json:"filecontent"`
}
type certkey struct {
	Name   string `json:"certkey"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Link   string `json:"linkcertkeyname"`
	Format string `json:"inform"`
	Domain bool   `json:"nodomaincheck"`
}
type Double struct {
	URL, Pin, Credential string
	Port, ProbePort      int
	mu                   sync.Mutex
	serial               string
	files                map[string][]byte
	certkeys             map[string]certkey
	changed              bool
	count                map[string]int
	faults               Faults
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	cert, key := pair(t, clk, "old")
	d := &Double{
		Credential: "operator:" + hex.EncodeToString(secret), serial: "ADC-0001",
		files:    map[string][]byte{"old.crt": pki.EncodeCertificatesPEM(cert), "old.key": key.Reveal()},
		certkeys: map[string]certkey{Site: {Name: Site, Cert: "old.crt", Key: "old.key", Format: "PEM"}},
		count:    map[string]int{},
	}
	admin := httptest.NewTLSServer(http.HandlerFunc(d.handle))
	t.Cleanup(admin.Close)
	d.URL, d.Pin = admin.URL, pki.SPKIFingerprint(admin.Certificate())
	d.Port = admin.Listener.Addr().(*net.TCPAddr).Port
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.ProbePort = l.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.certificate}
	go func() { _ = srv.Serve(tls.NewListener(l, cfg)) }()
	t.Cleanup(func() { _ = srv.Close(); _ = l.Close() })
	return d
}

func pair(t testing.TB, clk clock.Clock, name string) (*x509.Certificate, vault.Secret) {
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
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{"site.example.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 365 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemKey, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pemKey
}

func NewDelivery(t testing.TB, clk clock.Clock) adapters.Request {
	cert, key := pair(t, clk, "new")
	return adapters.Request{Fingerprint: pki.Fingerprint(cert), Bundle: pki.Bundle{Leaf: cert}, Key: key}
}

func (d *Double) SetFaults(f Faults) { d.mu.Lock(); defer d.mu.Unlock(); d.faults = f }
func (d *Double) Count(operation string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.count[operation]
}
func (d *Double) RemoveBinding()  { d.mu.Lock(); defer d.mu.Unlock(); delete(d.certkeys, Site) }
func (d *Double) ChangeIdentity() { d.mu.Lock(); defer d.mu.Unlock(); d.serial += "-B" }
func (d *Double) CurrentFingerprint() string {
	cert, err := d.certificate(nil)
	if err != nil {
		return ""
	}
	return pki.Fingerprint(cert.Leaf)
}

func (d *Double) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.certkeys[Site]
	chain := append([]byte(nil), d.files[row.Cert]...)
	for len(chain) > 0 && row.Link != "" {
		ca := d.certkeys[row.Link]
		if ca.Name == "" || ca.Link == row.Link {
			break
		}
		chain = append(chain, d.files[ca.Cert]...)
		row = ca
	}
	pair, err := tls.X509KeyPair(chain, d.files[d.certkeys[Site].Key])
	return &pair, err
}

func reply(w http.ResponseWriter, status int, key string, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{key: value})
}
func lose(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.faults.RejectAuth || r.Header.Get("X-NITRO-USER")+":"+r.Header.Get("X-NITRO-PASS") != d.Credential {
		reply(w, 401, "errorcode", 354)
		return
	}
	resource := strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/")
	name := ""
	resource, name, _ = strings.Cut(resource, "/")
	if r.Method == http.MethodGet {
		d.read(w, r, resource, name)
		return
	}
	if r.Method != http.MethodPost {
		reply(w, 405, "errorcode", 1)
		return
	}
	if d.faults.Busy {
		w.Header().Set("Retry-After", "1")
		reply(w, 429, "errorcode", 1)
		return
	}
	d.write(w, r, resource)
}

func (d *Double) read(w http.ResponseWriter, r *http.Request, resource, name string) {
	switch resource {
	case "nshardware":
		if r.URL.RawQuery != "attrs=serialno" {
			reply(w, 400, "errorcode", 1)
			return
		}
		serial := d.serial
		if d.faults.NoIdentity {
			serial = ""
		}
		data := map[string]string{"serialno": serial}
		if d.faults.ObjectEnvelope {
			reply(w, 200, resource, data)
			return
		}
		reply(w, 200, resource, []map[string]string{data})
	case "systemfile":
		const directoryQuery = "args=filelocation:" + dir + "&attrs=filename,filelocation,filesize"
		if r.URL.RawQuery == directoryQuery {
			files := []map[string]any{}
			for name, raw := range d.files {
				row := map[string]any{"filename": name, "filelocation": dir, "filesize": len(raw)}
				if d.faults.DirectoryContents && name == "old.key" {
					row["filecontent"] = base64.StdEncoding.EncodeToString(raw)
				}
				files = append(files, row)
			}
			reply(w, 200, resource, files)
			return
		}
		value, prefix := strings.CutPrefix(r.URL.RawQuery, "args=filename:")
		escaped, suffix := strings.CutSuffix(value, ",filelocation:"+dir)
		fileName, err := url.QueryUnescape(escaped)
		ok := prefix && suffix && err == nil && escaped == url.QueryEscape(fileName)
		if !ok {
			reply(w, 400, "errorcode", 1)
			return
		}
		d.count["read-file:"+fileName]++
		raw, found := d.files[fileName]
		if !ok || !found {
			reply(w, 404, "errorcode", 1155)
			return
		}
		reply(w, 200, resource, []file{{Name: fileName, Location: dir, Encoding: "BASE64", Content: base64.StdEncoding.EncodeToString(raw)}})
	case "sslcertkey":
		if r.URL.RawQuery != "attrs=certkey,cert,key,linkcertkeyname,inform,fipskey,hsmkey" {
			reply(w, 400, "errorcode", 1)
			return
		}
		rows := []certkey{}
		for key, row := range d.certkeys {
			if name == "" || name == key {
				if row.Cert != "" && !strings.HasPrefix(row.Cert, "/") {
					row.Cert = dir + "/" + row.Cert
				}
				if row.Key != "" && !strings.HasPrefix(row.Key, "/") {
					row.Key = dir + "/" + row.Key
				}
				rows = append(rows, row)
			}
		}
		reply(w, 200, resource, rows)
	case "sslcertkey_binding":
		if _, found := d.certkeys[name]; !found {
			reply(w, 404, "errorcode", 258)
			return
		}
		service := "backend-service"
		if d.faults.ManagementReference {
			service = "nshttps-127.0.0.1-443"
		}
		vservers := []map[string]string{{"vservername": "vip-east"}, {"vservername": "vip-west"}}
		if d.faults.RemoveReference {
			vservers = vservers[1:]
		}
		if d.faults.NoReferences {
			reply(w, 200, resource, []map[string]string{{"certkey": name}})
			return
		}
		if d.faults.ExtraReference {
			vservers = append(vservers, map[string]string{"vservername": "vip-new"})
		}
		data := map[string]any{
			"certkey":                       name,
			"sslcertkey_sslvserver_binding": vservers,
			"sslcertkey_service_binding":    []map[string]string{{"servicename": service}},
		}
		if d.faults.OtherReference {
			data["sslcertkey_sslprofile_binding"] = []map[string]string{{"sslprofile": "ssl-extra"}}
		}
		reply(w, 200, resource, []map[string]any{data})
	case "nsconfig":
		result := map[string]bool{}
		if !d.faults.NoSaveEvidence {
			result["configchanged"] = d.changed
		}
		if d.faults.ObjectEnvelope {
			reply(w, 200, resource, result)
			return
		}
		reply(w, 200, resource, []map[string]bool{result})
	default:
		reply(w, 404, "errorcode", 258)
	}
}

func (d *Double) write(w http.ResponseWriter, r *http.Request, resource string) {
	action, ok := strings.CutPrefix(r.URL.RawQuery, "action=")
	if r.URL.RawQuery != "" && !ok {
		reply(w, 400, "errorcode", 1)
		return
	}
	var body struct {
		File   file    `json:"systemfile"`
		Key    certkey `json:"sslcertkey"`
		Config *struct {
			All bool `json:"all"`
		} `json:"nsconfig"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		reply(w, 400, "errorcode", 1)
		return
	}
	switch resource {
	case "systemfile":
		if body.File.Location != dir || body.File.Encoding != "BASE64" {
			reply(w, 400, "errorcode", 1)
			return
		}
		if _, exists := d.files[body.File.Name]; exists {
			reply(w, 409, "errorcode", 273)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.File.Content)
		if err != nil {
			reply(w, 400, "errorcode", 1)
			return
		}
		if d.faults.DropUpload {
			d.faults.DropUpload = false
			d.count["drop-upload"]++
			lose(w)
			return
		}
		d.files[body.File.Name] = raw
		d.count["upload"]++
		if d.faults.LoseUpload {
			d.faults.LoseUpload = false
			lose(w)
			return
		}
	case "sslcertkey":
		row, found := d.certkeys[body.Key.Name]
		switch action {
		case "":
			if d.faults.RejectCA || found || body.Key.Key != "" || d.files[body.Key.Cert] == nil {
				reply(w, 400, "errorcode", 1)
				return
			}
			d.certkeys[body.Key.Name] = body.Key
		case "update":
			if !found || !body.Key.Domain || d.faults.RejectKey {
				reply(w, 400, "errorcode", 1632)
				return
			}
			if _, err := tls.X509KeyPair(d.files[body.Key.Cert], d.files[body.Key.Key]); err != nil {
				reply(w, 400, "errorcode", 1632)
				return
			}
			row.Cert, row.Key = body.Key.Cert, body.Key.Key
			if d.faults.IssuerChangesAfterUpdate {
				row.Link = "foreign-issuer"
			}
			d.certkeys[row.Name] = row
			d.changed = true
			d.count["update"]++
			if d.faults.LoseUpdate {
				d.faults.LoseUpdate = false
				lose(w)
				return
			}
		case "link", "unlink":
			if !found || (action == "link" && d.certkeys[body.Key.Link].Name == "") {
				reply(w, 400, "errorcode", 1)
				return
			}
			if action == "link" {
				child, childErr := pki.ParseCertificatesPEM(d.files[row.Cert])
				issuer, issuerErr := pki.ParseCertificatesPEM(d.files[d.certkeys[body.Key.Link].Cert])
				if childErr != nil || issuerErr != nil || len(child) != 1 || len(issuer) != 1 || child[0].CheckSignatureFrom(issuer[0]) != nil {
					reply(w, 400, "errorcode", 1)
					return
				}
			}
			row.Link = body.Key.Link
			d.certkeys[row.Name] = row
			d.count[action]++
			if action == "link" && row.Name == Site && d.faults.OtherReferenceAfterLink {
				d.faults.OtherReference = true
			}
			d.changed = true
			if d.faults.LoseLink {
				d.faults.LoseLink = false
				lose(w)
				return
			}
		default:
			reply(w, 405, "errorcode", 1)
			return
		}
		d.changed = true
	case "nsconfig":
		if action != "save" || body.Config == nil || body.Config.All {
			reply(w, 405, "errorcode", 1)
			return
		}
		d.changed = false
		d.count["save"]++
		if d.faults.LoseSave {
			d.faults.LoseSave = false
			lose(w)
			return
		}
	default:
		reply(w, 405, "errorcode", 1)
		return
	}
	reply(w, 200, "errorcode", 0)
}

func (d *Double) SetFile(name string, raw []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files[name] = append([]byte(nil), raw...)
}

func (d *Double) MoveCurrentFiles() {
	d.mu.Lock()
	defer d.mu.Unlock()
	current := d.certkeys[Site]
	d.files["changed.crt"] = d.files[current.Cert]
	current.Cert = "changed.crt"
	d.certkeys[Site] = current
}

func (d *Double) UseCombinedFile() {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.certkeys[Site]
	row.Cert = row.Key
	d.certkeys[Site] = row
}

func (d *Double) SetCertkey(name, cert, key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.certkeys[name] = certkey{Name: name, Cert: cert, Key: key, Format: "PEM"}
}
