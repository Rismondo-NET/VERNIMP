package f5double

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const Partition = "Tenant"
const Site = "/Tenant/site"
const fileTransfers = "/mgmt/shared/file-transfer/uploads/"
const uploadDir = "/var/config/rest/downloads/"
const certObjects = "/mgmt/tm/sys/file/ssl-cert/"
const keyObjects = "/mgmt/tm/sys/file/ssl-key/"
const profile = "/mgmt/tm/ltm/profile/client-ssl"

type Faults struct {
	RejectAuth, Busy, RejectKey, LoseUpload, LoseInstall, LosePatch, LoseSave, NoIdentity           bool
	TransactionBusy, AcceptSave, DiscardInstall, DiscardPatch, ConcurrentInstall, InheritedChildren bool
	EmptyVirtuals, OmitVirtualItems, IncompleteVirtualProfiles                                      bool
}
type certPair struct {
	Name  string `json:"name"`
	Cert  string `json:"cert"`
	Key   string `json:"key"`
	Chain string `json:"chain"`
	Usage string `json:"usage"`
}

type Double struct {
	URL, Pin, Credential string
	Port, ProbePort      int
	mu                   sync.Mutex
	identity             string
	partition            string
	files, uploads       map[string][]byte
	current              certPair
	exists               bool
	count                map[string]int
	faults               Faults
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	return StartPartition(t, clk, Partition)
}

func StartPartition(t testing.TB, clk clock.Clock, partition string) *Double {
	t.Helper()
	base := "/" + partition
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	cert, key := pair(t, clk, "old")
	d := &Double{
		partition: partition, Credential: partition + ":operator:" + hex.EncodeToString(secret), identity: "BIG-IP-0001",
		files:   map[string][]byte{base + "/old.crt": pki.EncodeCertificatesPEM(cert), base + "/old.key": key.Reveal()},
		uploads: map[string][]byte{}, current: certPair{Name: "default", Cert: base + "/old.crt", Key: base + "/old.key", Chain: "none", Usage: "SERVER"},
		exists: true, count: map[string]int{},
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
func (d *Double) RemoveBinding()  { d.mu.Lock(); defer d.mu.Unlock(); d.exists = false }
func (d *Double) ChangeIdentity() { d.mu.Lock(); defer d.mu.Unlock(); d.identity += "-B" }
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
	chain := append([]byte(nil), d.files[d.current.Cert]...)
	if d.current.Chain != "none" {
		chain = append(chain, d.files[d.current.Chain]...)
	}
	pair, err := tls.X509KeyPair(chain, d.files[d.current.Key])
	return &pair, err
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func status(w http.ResponseWriter, code int) { reply(w, code, map[string]int{"code": code}) }
func lose(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	user, password, ok := r.BasicAuth()
	if !ok || d.faults.RejectAuth || d.partition+":"+user+":"+password != d.Credential {
		status(w, 401)
		return
	}
	if r.Method == http.MethodGet {
		d.read(w, r)
		return
	}
	if d.faults.TransactionBusy {
		w.Header().Set("Retry-After", "1")
		status(w, 409)
		return
	}
	if d.faults.Busy {
		w.Header().Set("Retry-After", "1")
		status(w, 429)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPatch {
		status(w, 405)
		return
	}
	d.write(w, r)
}

func (d *Double) read(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	site := "/" + d.partition + "/site"
	row := map[string]any{"fullPath": site, "defaultsFrom": "/Common/clientssl", "certKeyChain": []certPair{d.current}}
	switch {
	case path == "/mgmt/tm/cm/device":
		identity := d.identity
		if d.faults.NoIdentity {
			identity = "none"
		}
		reply(w, 200, map[string]any{"items": []map[string]string{{"chassisId": "FOREIGN", "selfDevice": "false"}, {"chassisId": identity, "selfDevice": "true"}}})
	case path == profile:
		items := []any{}
		if d.exists {
			items = append(items, row)
			if d.faults.InheritedChildren {
				items = append(items, map[string]any{"fullPath": "/" + d.partition + "/child", "defaultsFrom": site, "inheritCertkeychain": "true"}, map[string]any{"fullPath": "/" + d.partition + "/overrides", "defaultsFrom": site, "inheritCertkeychain": false})
			}
		}
		reply(w, 200, map[string]any{"totalItems": len(items), "items": items})
	case path == profile+"/~"+d.partition+"~site" && d.exists:
		reply(w, 200, row)
	case path == "/mgmt/tm/ltm/virtual" && r.URL.Query().Get("expandSubcollections") == "true":
		if d.faults.OmitVirtualItems {
			reply(w, 200, map[string]any{})
			return
		}
		if d.faults.EmptyVirtuals {
			reply(w, 200, map[string]any{"totalItems": 0, "items": []any{}})
			return
		}
		items := []map[string]any{
			{"fullPath": "/" + d.partition + "/apps/vip-west", "profilesReference": map[string]any{"items": []map[string]string{{"fullPath": site, "context": "clientside"}}}},
			{"fullPath": "/" + d.partition + "/vip-east", "profilesReference": map[string]any{"items": []map[string]string{{"fullPath": site, "context": "all"}}}},
			{"fullPath": "/" + d.partition + "/other", "profilesReference": map[string]any{"items": []map[string]string{{"fullPath": "/Common/clientssl", "context": "all"}}}},
		}
		if d.faults.IncompleteVirtualProfiles {
			items[1]["profilesReference"] = map[string]string{"link": "/mgmt/tm/ltm/virtual/~Tenant~vip-east/profiles"}
		}
		reply(w, 200, map[string]any{"totalItems": len(items), "items": items})
	case strings.HasPrefix(path, fileTransfers):
		d.count["upload-read"]++
		status(w, 405)
	case strings.HasPrefix(path, certObjects) || strings.HasPrefix(path, keyObjects):
		root := certObjects
		if strings.HasPrefix(path, keyObjects) {
			root = keyObjects
		}
		decoded := strings.ReplaceAll(strings.TrimPrefix(path, root), "~", "/")
		raw, found := d.files[decoded]
		if !found {
			status(w, 404)
			return
		}
		partition, name, _ := strings.Cut(strings.TrimPrefix(decoded, "/"), "/")
		sum := sha1.Sum(raw)
		value := map[string]any{"name": name, "partition": partition, "fullPath": decoded, "checksum": fmt.Sprintf("SHA1:%d:%x", len(raw), sum)}
		if root == certObjects {
			certs, err := pki.ParseCertificatesPEM(raw)
			if err != nil {
				status(w, 500)
				return
			}
			fp := strings.ToUpper(pki.Fingerprint(certs[0]))
			var octets []string
			for i := 0; i < len(fp); i += 2 {
				octets = append(octets, fp[i:i+2])
			}
			value["fingerprint"] = "SHA256/" + strings.Join(octets, ":")
			value["expirationDate"] = certs[0].NotAfter.Unix()
			value["subjectAlternativeName"] = "DNS:" + strings.Join(certs[0].DNSNames, ", DNS:")
		}
		reply(w, 200, value)
	default:
		status(w, 404)
	}
}

func (d *Double) write(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, fileTransfers) && r.Method == http.MethodPost:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		name := strings.TrimPrefix(path, fileTransfers)
		if err != nil || len(raw) == 0 || r.Header.Get("Content-Range") != fmt.Sprintf("0-%d/%d", len(raw)-1, len(raw)) {
			status(w, 400)
			return
		}
		if old, found := d.uploads[name]; found && !bytes.Equal(old, raw) {
			status(w, 409)
			return
		}
		d.uploads[name] = raw
		d.count["upload"]++
		if d.faults.ConcurrentInstall && strings.HasSuffix(name, ".crt") {
			d.faults.ConcurrentInstall = false
			certs, err := pki.ParseCertificatesPEM(raw)
			if err == nil {
				d.files["/"+d.partition+"/vn-"+pki.Fingerprint(certs[0])+".crt"] = raw
			}
		}
		if d.faults.LoseUpload {
			d.faults.LoseUpload = false
			lose(w)
			return
		}
	case (path == "/mgmt/tm/sys/crypto/cert" || path == "/mgmt/tm/sys/crypto/key") && r.Method == http.MethodPost:
		var body struct {
			Command   string `json:"command"`
			Name      string `json:"name"`
			Partition string `json:"partition"`
			From      string `json:"from-local-file"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Command != "install" || body.Partition != d.partition {
			status(w, 400)
			return
		}
		from, ok := strings.CutPrefix(body.From, uploadDir)
		raw, found := d.uploads[from]
		if !ok || !found {
			status(w, 404)
			return
		}
		target := "/" + d.partition + "/" + body.Name
		if _, found := d.files[target]; found {
			d.count["overwrite"]++
			status(w, 409)
			return
		}
		if d.faults.RejectKey && strings.HasSuffix(target, ".key") {
			status(w, 400)
			return
		}
		d.count["install:"+path]++
		if !d.faults.DiscardInstall {
			d.files[target] = raw
		}
		d.count["install"]++
		if d.faults.LoseInstall {
			d.faults.LoseInstall = false
			lose(w)
			return
		}
	case path == profile+"/~"+d.partition+"~site" && r.Method == http.MethodPatch:
		if !d.exists {
			status(w, 404)
			return
		}
		var body struct {
			Pairs []certPair `json:"certKeyChain"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Pairs) != 1 {
			status(w, 400)
			return
		}
		p := body.Pairs[0]
		if _, err := tls.X509KeyPair(d.files[p.Cert], d.files[p.Key]); err != nil {
			status(w, 400)
			return
		}
		if p.Chain != "none" && d.files[p.Chain] == nil {
			status(w, 400)
			return
		}
		if !d.faults.DiscardPatch {
			d.current = p
		}
		d.count["patch"]++
		if d.faults.LosePatch {
			d.faults.LosePatch = false
			lose(w)
			return
		}
	case path == "/mgmt/tm/sys/config" && r.Method == http.MethodPost:
		var body struct {
			Command string `json:"command"`
			Options []struct {
				Partitions string `json:"partitions"`
			} `json:"options"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Command != "save" ||
			len(body.Options) != 1 || body.Options[0].Partitions != "{ "+d.partition+" }" {
			status(w, 400)
			return
		}
		d.count["save"]++
		if d.faults.AcceptSave {
			status(w, http.StatusAccepted)
			return
		}
		if d.faults.LoseSave {
			d.faults.LoseSave = false
			lose(w)
			return
		}
	default:
		status(w, 405)
		return
	}
	reply(w, 200, map[string]any{})
}

func (d *Double) SetFile(name string, raw []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files[name] = append([]byte(nil), raw...)
}

func (d *Double) MoveCurrentFiles() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files["/"+d.partition+"/changed.crt"] = d.files[d.current.Cert]
	d.current.Cert = "/" + d.partition + "/changed.crt"
}
