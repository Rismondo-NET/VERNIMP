// Package truenasdouble provides a loopback HTTPS double of the TrueNAS CORE
// REST API (/api/v2.0) and its web UI TLS listener for delivery tests. The API
// and the web UI share one port, as on the appliance.
package truenasdouble

import (
	"bytes"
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
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const api = "/api/v2.0"

// Faults changes how the double reacts to later requests.
type Faults struct {
	OccupiedName  string
	ImportPending bool
	// Drop acknowledgements after applying these writes.
	LostImport, LostSelection, LostRestart bool
	// KeepServing: ui_restart leaves the web UI on the certificate it served
	// before, so a live probe sees the previous certificate.
	KeepServing bool
	// Outage: TLS handshakes fail for this long after ui_restart.
	Outage time.Duration
}

// Counts records what the double was asked to do.
type Counts struct{ Reads, Imports, Selects, Restarts, Outages int }

type cert struct {
	id    int
	name  string
	chain string // PEM full chain as the API returns it
	tls   *tls.Certificate
}

type job struct {
	ID     int    `json:"id"`
	Method string `json:"method"`
	State  string `json:"state"`
}

type Double struct {
	Host       string
	Port       int
	Credential string // generated API key for this in-process double
	HostID     string

	clk           clock.Clock
	mu            sync.Mutex
	certs         []*cert
	selected      int // ui_certificate id
	served        *cert
	jobs          []job
	faults        Faults
	counts        Counts
	restartsUntil time.Time
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	d := &Double{Host: "127.0.0.1", Credential: "1-" + randomHex(t, 32), HostID: randomHex(t, 32), clk: clk}
	factory := generated(t, clk, "truenas_default")
	d.certs = []*cert{{id: 1, name: "default", chain: chainPEM(factory), tls: factory}}
	d.selected, d.served = 1, d.certs[0]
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

func randomHex(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func generated(t testing.TB, clk clock.Clock, commonName string) *tls.Certificate {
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
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"truenas.example.test"},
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

func chainPEM(c *tls.Certificate) string {
	var b bytes.Buffer
	for _, der := range c.Certificate {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return b.String()
}

func (d *Double) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.clk.Now().Before(d.restartsUntil) {
		d.counts.Outages++
		return nil, errors.New("web UI is restarting")
	}
	return d.served.tls, nil
}

func (d *Double) Address() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

func (d *Double) FactoryPin() string         { return pki.SPKIFingerprint(d.factory().Leaf) }
func (d *Double) FactoryFingerprint() string { return pki.Fingerprint(d.factory().Leaf) }

func (d *Double) factory() *tls.Certificate {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.certs[0].tls
}

// CurrentPin and CurrentFingerprint describe what the web UI serves now.
func (d *Double) CurrentPin() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.SPKIFingerprint(d.served.tls.Leaf)
}

func (d *Double) CurrentFingerprint() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.served.tls.Leaf)
}

// SelectedID is the ui_certificate id held in the system configuration.
func (d *Double) SelectedID() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.selected
}

// CertificateCount is the number of certificate objects on the appliance.
func (d *Double) CertificateCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.certs)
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

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/current" && r.Method == http.MethodGet && r.URL.RawQuery == "" {
		d.socket(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+d.Credential {
		respond(w, http.StatusUnauthorized, map[string]string{"message": "Invalid credentials"})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == api+"/system/host_id" && r.URL.RawQuery == "":
		d.read()
		respond(w, http.StatusOK, d.HostID)
	case r.Method == http.MethodGet && r.URL.Path == api+"/system/general" && r.URL.RawQuery == "":
		d.read()
		respond(w, http.StatusOK, d.general())
	case r.Method == http.MethodGet && r.URL.Path == api+"/certificate" && r.URL.RawQuery == "":
		d.read()
		respond(w, http.StatusOK, d.certificateRows())
	case r.Method == http.MethodGet && r.URL.Path == api+"/core/get_jobs":
		d.read()
		d.getJobs(w, r)
	case r.Method == http.MethodPost && r.URL.Path == api+"/certificate" && r.URL.RawQuery == "":
		d.importCertificate(w, r)
	case r.Method == http.MethodPut && r.URL.Path == api+"/system/general" && r.URL.RawQuery == "":
		d.selectCertificate(w, r)
	case r.Method == http.MethodPost && r.URL.Path == api+"/system/general/ui_restart" && r.URL.RawQuery == "":
		d.restart(w, r)
	default:
		respond(w, http.StatusNotFound, map[string]string{"message": "Not found"})
	}
}

func (d *Double) read() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.counts.Reads++
}

func (d *Double) general() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	return map[string]any{"ui_certificate": map[string]any{"id": d.selected}}
}

func (d *Double) certificateRows() []map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows := make([]map[string]any, 0, len(d.certs))
	for _, c := range d.certs {
		rows = append(rows, map[string]any{"id": c.id, "name": c.name, "certificate": c.chain})
	}
	if d.faults.OccupiedName != "" {
		rows = append(rows, map[string]any{"id": 900, "name": d.faults.OccupiedName, "certificate": d.certs[0].chain})
	}
	return rows
}

func (d *Double) getJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if len(q) != 1 || len(q[firstKey(q)]) != 1 {
		respond(w, http.StatusBadRequest, map[string]string{"message": "unsupported filter"})
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []job{}
	switch {
	case q.Has("method"):
		if d.faults.ImportPending {
			out = append(out, job{ID: 99, Method: "certificate.create", State: "RUNNING"})
		}
		for _, j := range d.jobs {
			if j.Method == q.Get("method") {
				out = append(out, j)
			}
		}
	case q.Has("id"):
		id, err := strconv.Atoi(q.Get("id"))
		if err != nil {
			respond(w, http.StatusBadRequest, map[string]string{"message": "invalid id"})
			return
		}
		for _, j := range d.jobs {
			if j.ID == id {
				out = append(out, j)
			}
		}
	default:
		respond(w, http.StatusBadRequest, map[string]string{"message": "unsupported filter"})
		return
	}
	respond(w, http.StatusOK, out)
}

func firstKey[V any](m map[string]V) string {
	for k := range m {
		return k
	}
	return ""
}

func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		respond(w, http.StatusUnprocessableEntity, map[string]string{"message": "invalid request body"})
		return false
	}
	return true
}

func (d *Double) importCertificate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"privatekey"`
		CreateType  string `json:"create_type"`
	}
	if !decodeStrict(w, r, &body) {
		return
	}
	pair, err := tls.X509KeyPair([]byte(body.Certificate), []byte(body.PrivateKey))
	if err != nil || body.Name == "" || body.CreateType != "CERTIFICATE_CREATE_IMPORTED" {
		// The appliance message never echoes key material.
		respond(w, http.StatusUnprocessableEntity, map[string]string{"message": "certificate_create.validation failed"})
		return
	}
	d.mu.Lock()
	for _, c := range d.certs {
		if c.name == body.Name {
			d.mu.Unlock()
			respond(w, http.StatusUnprocessableEntity, map[string]string{"message": "certificate name already exists"})
			return
		}
	}
	d.counts.Imports++
	id := d.certs[len(d.certs)-1].id + 1
	d.certs = append(d.certs, &cert{id: id, name: body.Name, chain: chainPEM(&pair), tls: &pair})
	jobID := len(d.jobs) + 1
	d.jobs = append(d.jobs, job{ID: jobID, Method: "certificate.create", State: "SUCCESS"})
	d.mu.Unlock()
	respond(w, http.StatusOK, jobID)
}

func (d *Double) selectCertificate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UICertificate *int `json:"ui_certificate"`
	}
	if !decodeStrict(w, r, &body) {
		return
	}
	if body.UICertificate == nil {
		respond(w, http.StatusUnprocessableEntity, map[string]string{"message": "ui_certificate is required"})
		return
	}
	d.mu.Lock()
	found := false
	for _, c := range d.certs {
		found = found || c.id == *body.UICertificate
	}
	if !found {
		d.mu.Unlock()
		respond(w, http.StatusUnprocessableEntity, map[string]string{"message": "ui_certificate does not exist"})
		return
	}
	d.counts.Selects++
	d.selected = *body.UICertificate
	d.mu.Unlock()
	respond(w, http.StatusOK, d.general())
}

func (d *Double) restart(w http.ResponseWriter, r *http.Request) {
	var delay json.Number
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64))
	dec.UseNumber()
	if err := dec.Decode(&delay); err != nil || delay.String() != "2" {
		respond(w, http.StatusUnprocessableEntity, map[string]string{"message": "delay must be 2"})
		return
	}
	d.mu.Lock()
	d.counts.Restarts++
	if !d.faults.KeepServing {
		for _, c := range d.certs {
			if c.id == d.selected {
				d.served = c
			}
		}
	}
	d.restartsUntil = d.clk.Now().Add(d.faults.Outage)
	d.mu.Unlock()
	respond(w, http.StatusOK, nil)
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
