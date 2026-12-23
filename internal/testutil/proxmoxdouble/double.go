// Package proxmoxdouble provides a loopback HTTPS certificate API and TLS
// listener for Proxmox adapter and delivery tests.
package proxmoxdouble

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

type Product string

const (
	VE     Product = "proxmox-ve"
	Backup Product = "proxmox-backup"
	Mail   Product = "proxmox-mail"
)

type Faults struct {
	RejectAuth, RejectWrite, ResetUpload, ResetDelete, ServePrevious bool
	DropChain                                                        bool // keeps only the leaf of an upload
	WriteStatus                                                      int
	ConfigStatus                                                     int
	Slow, Outage                                                     time.Duration
}

type Counts struct{ Reads, Uploads, Deletes, Outages int }

type Double struct {
	Product    Product
	Host, Node string
	Port       int
	Credential string // generated for this in-process double

	clk                       clock.Clock
	mu                        sync.Mutex
	factory, selected, served *tls.Certificate
	cluster                   string
	nodeConfig                map[string]any
	faults                    Faults
	counts                    Counts
	restartsUntil             time.Time
}

func Start(t testing.TB, clk clock.Clock, product Product) *Double {
	t.Helper()
	entropy := make([]byte, 12)
	if _, err := rand.Read(entropy); err != nil {
		t.Fatal(err)
	}
	secret := hex.EncodeToString(entropy)
	credentials := map[Product]string{
		VE: "operator@pve!certs=" + secret, Backup: "operator@pbs!certs:" + secret, Mail: "operator@pmg:" + secret,
	}
	factory := generatedCertificate(t, clk, "factory")
	d := &Double{Product: product, Node: "node-01", Host: "127.0.0.1", Credential: credentials[product],
		clk: clk, factory: factory, selected: factory, served: factory, cluster: "cluster-a"}
	l, err := net.Listen("tcp", net.JoinHostPort(d.Host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	d.Port = l.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: http.HandlerFunc(d.handle), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.certificate}
	go func() { _ = srv.Serve(tls.NewListener(l, tlsCfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	return d
}

func generatedCertificate(t testing.TB, clk clock.Clock, commonName string) *tls.Certificate {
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
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:  []string{"node-01.example.test"},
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
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func (d *Double) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.clk.Now().Before(d.restartsUntil) {
		d.counts.Outages++
		return nil, errors.New("proxy is reloading")
	}
	return d.served, nil
}

func (d *Double) Address() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

func (d *Double) FactoryPin() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.SPKIFingerprint(d.factory.Leaf)
}

func (d *Double) FactoryFingerprint() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.factory.Leaf)
}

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

func (d *Double) Counts() Counts {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counts
}

func (d *Double) SetFaults(faults Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = faults
}

// SetCluster models a cluster join or a standalone node with no cluster row.
func (d *Double) SetCluster(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cluster = name
}

func (d *Double) SetNodeConfig(config map[string]any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nodeConfig = config
}

// RotateFactory regenerates the fallback while the proxy uses a custom pair.
func (d *Double) RotateFactory(t testing.TB) {
	t.Helper()
	factory := generatedCertificate(t, d.clk, "rotated-factory")
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.selected == d.factory || d.served == d.factory {
		t.Fatal("rotating a factory fallback requires an active custom pair")
	}
	d.factory = factory
}

// NewDelivery generates a leaf and key distinct from every device certificate.
func (d *Double) NewDelivery(t testing.TB) adapters.Request {
	t.Helper()
	cert := generatedCertificate(t, d.clk, "delivery")
	key, err := pki.MarshalPKCS8(cert.PrivateKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	return adapters.Request{
		Fingerprint: pki.Fingerprint(cert.Leaf), Key: key, Bundle: pki.Bundle{Leaf: cert.Leaf},
		Endpoint: &adapters.Endpoint{Host: d.Host, Port: d.Port, SNI: d.Host},
	}
}

// SetForeign starts the device with an existing custom certificate whose key
// is unknown to the application. The factory fallback remains available.
func (d *Double) SetForeign(t testing.TB) {
	t.Helper()
	foreign := generatedCertificate(t, d.clk, "unmanaged")
	d.mu.Lock()
	defer d.mu.Unlock()
	d.selected, d.served = foreign, foreign
}

const api = "/api2/json"

// ForgetChain leaves only the leaf in the certificate file and on the wire, as
// an edit by hand would.
func (d *Double) ForgetChain() {
	d.mu.Lock()
	defer d.mu.Unlock()
	cert := *d.selected
	cert.Certificate = cert.Certificate[:1]
	d.selected, d.served = &cert, &cert
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	faults := d.faults
	d.mu.Unlock()
	if faults.Slow > 0 && d.clk.Sleep(r.Context(), faults.Slow) != nil {
		return
	}
	const ticket = "PMG:fixture-ticket"
	const csrf = "fixture-xsrf"
	if d.Product == Mail && r.Method == http.MethodPost && r.URL.Path == api+"/access/ticket" {
		user, password, _ := strings.Cut(d.Credential, ":")
		if faults.RejectAuth || r.FormValue("username") != user || r.FormValue("password") != password {
			respond(w, http.StatusUnauthorized, nil)
			return
		}
		respond(w, http.StatusOK, map[string]string{"ticket": ticket, "CSRFPreventionToken": csrf})
		return
	}
	authorized := false
	switch d.Product {
	case VE:
		authorized = r.Header.Get("Authorization") == "PVEAPIToken="+d.Credential
	case Backup:
		authorized = r.Header.Get("Authorization") == "PBSAPIToken="+d.Credential
	case Mail:
		cookie, _ := r.Cookie("PMGAuthCookie")
		authorized = cookie != nil && cookie.Value == ticket &&
			(r.Method == http.MethodGet || r.Header.Get("CSRFPreventionToken") == csrf)
	}
	if !authorized || faults.RejectAuth {
		respond(w, http.StatusUnauthorized, nil)
		return
	}
	if r.Method == http.MethodGet {
		d.read(w, r)
		return
	}
	path := api + "/nodes/" + d.Node + "/certificates/custom"
	if d.Product == Mail {
		path += "/api"
	}
	if r.URL.Path != path || (r.Method != http.MethodPost && r.Method != http.MethodDelete) {
		respond(w, http.StatusNotFound, nil)
		return
	}
	d.mutate(w, r, faults)
}

func (d *Double) read(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.counts.Reads++
	selected, factory := d.selected, d.factory
	cluster, config, configStatus := d.cluster, d.nodeConfig, d.faults.ConfigStatus
	d.mu.Unlock()
	switch r.URL.Path {
	case api + "/cluster/status":
		if d.Product == VE {
			if cluster == "" {
				respond(w, http.StatusOK, []map[string]any{
					{"type": "node", "name": d.Node, "id": "node/" + d.Node, "nodeid": 0, "local": 1, "online": 1},
				})
				return
			}
			respond(w, http.StatusOK, []map[string]any{
				{"type": "cluster", "name": cluster, "id": "cluster"},
				{"type": "node", "name": d.Node, "id": "node/" + d.Node, "nodeid": 1, "local": 1, "online": 1},
				{"type": "node", "name": "node-peer", "id": "node/node-peer", "nodeid": 2, "local": 0, "online": 1},
			})
			return
		}
	case api + "/nodes/" + d.Node + "/config":
		if d.Product == VE {
			if configStatus != 0 {
				respond(w, configStatus, nil)
				return
			}
			if config == nil {
				config = map[string]any{}
			}
			respond(w, http.StatusOK, config)
			return
		}
	case api + "/nodes":
		if d.Product != VE {
			nodes := []map[string]string{{"node": d.Node}}
			if d.Product == Mail {
				nodes = append(nodes, map[string]string{"node": "node-peer"})
			}
			respond(w, http.StatusOK, nodes)
			return
		}
	case api + "/nodes/node-peer/certificates/info", api + "/nodes/" + d.Node + "/certificates/info":
		if strings.Contains(r.URL.Path, "/node-peer/") {
			selected = factory
		}
		var rows []map[string]any
		switch d.Product {
		case VE:
			rows = append(rows, certRow("pve-ssl.pem", factory.Leaf))
			if selected != factory {
				rows = append(rows, certRow("pveproxy-ssl.pem", selected.Leaf))
			}
		case Backup:
			// Backup Server returns its whole certificate file, the others only the leaf.
			row := certRow("proxy.pem", selected.Leaf)
			for _, der := range selected.Certificate[1:] {
				row["pem"] = row["pem"].(string) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			}
			rows = append(rows, row)
		case Mail:
			rows = append(rows, certRow("pmg-api.pem", selected.Leaf))
		}
		respond(w, http.StatusOK, rows)
		return
	}
	respond(w, http.StatusNotFound, nil)
}

func certRow(name string, leaf *x509.Certificate) map[string]any {
	fp := strings.ToUpper(pki.Fingerprint(leaf))
	parts := make([]string, 0, len(fp)/2)
	for i := 0; i < len(fp); i += 2 {
		parts = append(parts, fp[i:i+2])
	}
	return map[string]any{"filename": name, "fingerprint": strings.Join(parts, ":"), "notafter": leaf.NotAfter.Unix(),
		"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))}
}

func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (d *Double) mutate(w http.ResponseWriter, r *http.Request, faults Faults) {
	if faults.RejectWrite {
		respond(w, http.StatusForbidden, nil)
		return
	}
	if faults.WriteStatus != 0 {
		respond(w, faults.WriteStatus, nil)
		return
	}
	if r.Method == http.MethodDelete {
		if d.Product != VE || r.URL.RawQuery != "restart=1" {
			respond(w, http.StatusBadRequest, nil)
			return
		}
		d.mu.Lock()
		d.counts.Deletes++
		d.selected, d.served = d.factory, d.factory
		d.restartsUntil = d.clk.Now().Add(faults.Outage)
		d.mu.Unlock()
		if faults.ResetDelete {
			reset(w)
			return
		}
		respond(w, http.StatusOK, nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var payload struct{ Certificates, Key string }
	if d.Product == Backup {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			respond(w, http.StatusBadRequest, nil)
			return
		}
	} else {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("restart") != "1" || r.PostForm.Get("force") != "1" {
			respond(w, http.StatusBadRequest, nil)
			return
		}
		payload.Certificates, payload.Key = r.PostForm.Get("certificates"), r.PostForm.Get("key")
	}
	cert, err := tls.X509KeyPair([]byte(payload.Certificates), []byte(payload.Key))
	if err != nil || cert.Leaf == nil {
		respond(w, http.StatusBadRequest, nil)
		return
	}
	if faults.DropChain {
		cert.Certificate = cert.Certificate[:1]
	}
	d.mu.Lock()
	d.counts.Uploads++
	d.selected = &cert
	if !faults.ServePrevious {
		d.served = &cert
	}
	d.restartsUntil = d.clk.Now().Add(faults.Outage)
	d.mu.Unlock()
	if faults.ResetUpload {
		reset(w)
		return
	}
	respond(w, http.StatusOK, certRow("proxy.pem", cert.Leaf))
}

func reset(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}
