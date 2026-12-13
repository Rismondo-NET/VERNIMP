// Package vcenterdouble models the vCenter Machine SSL API over loopback TLS.
package vcenterdouble

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const (
	PNID    = "vc.lab.example.test"
	tlsPath = "/api/vcenter/certificate-management/vcenter/tls"
	roots   = "/api/vcenter/certificate-management/vcenter/trusted-root-chains"
)

type Faults struct {
	RejectAuth, LoseReply, KeepServingOld, Missing, WrongIdentity bool
	InvalidIdentity, HostAgent, ChangedVECS, PEMRoots             bool
	WriteStatus                                                   int
	Downtime                                                      time.Duration
	ServeOldUntil                                                 time.Time
}

type Double struct {
	Port       int
	Credential string

	mu          sync.Mutex
	factory     *tls.Certificate
	selected    *tls.Certificate
	served      *tls.Certificate
	roots       map[string]*x509.Certificate
	faults      Faults
	writes      int
	reads       int
	session     string
	clk         clock.Clock
	outageUntil time.Time
	activateAt  time.Time
	outages     int
	keyMarkers  []string
	installed   map[string]bool
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	factory := makeFactory(t, clk)
	var secrets [32]byte
	if _, err := rand.Read(secrets[:]); err != nil {
		t.Fatal(err)
	}
	d := &Double{factory: factory, selected: factory, served: factory, roots: map[string]*x509.Certificate{}, clk: clk,
		installed:  map[string]bool{},
		Credential: "operator@vsphere.local:" + hex.EncodeToString(secrets[:16]), session: hex.EncodeToString(secrets[16:])}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.Port = listener.Addr().(*net.TCPAddr).Port
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.outageUntil.IsZero() {
			if d.clk.Now().Before(d.outageUntil) {
				d.outages++
				return nil, errors.New("vCenter services are restarting")
			}
			d.outageUntil = time.Time{}
			if !d.faults.KeepServingOld {
				d.served = d.selected
			}
		}
		if !d.activateAt.IsZero() && !d.clk.Now().Before(d.activateAt) {
			d.activateAt = time.Time{}
			d.served = d.selected
		}
		return d.served, nil
	}}
	server := &http.Server{Handler: http.HandlerFunc(d.handle), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(tls.NewListener(listener, cfg)) }()
	t.Cleanup(func() { _ = server.Close() })
	return d
}

func makeFactory(t testing.TB, clk clock.Clock) *tls.Certificate {
	t.Helper()
	key, err := pki.GenerateKey(pki.RSA3072)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "vCenter factory"},
		DNSNames:  []string{PNID},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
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

func (d *Double) FactoryPin() string { return pki.SPKIFingerprint(d.factory.Leaf) }

func (d *Double) Served() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.served.Leaf)
}

func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

func (d *Double) Activate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.outageUntil = time.Time{}
	d.activateAt = time.Time{}
	d.served = d.selected
}

// RestoreServed simulates an operator restoring the still-served selection in VECS.
func (d *Double) RestoreServed() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.selected = d.served
	d.activateAt = time.Time{}
}

// ServeFactory simulates the HTTPS listener presenting a different certificate.
func (d *Double) ServeFactory() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.served = d.factory
}

func (d *Double) Outages() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.outages
}

func (d *Double) KeyMarkers() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.keyMarkers)
}

func (d *Double) AddTrust(t testing.TB, pem string) {
	t.Helper()
	certs, err := pki.ParseCertificatesPEM([]byte(pem))
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, crt := range certs {
		d.roots[pki.Fingerprint(crt)] = crt
	}
}

func (d *Double) Counts() (reads, writes, roots int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads, d.writes, len(d.roots)
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/sdk/vim25/8.0.1.0/ServiceInstance/ServiceInstance/content":
		id := "b9d8476d-0000-4000-8000-664b504d9207"
		if d.faults.WrongIdentity {
			id = "74194577-0000-4000-8000-0095a4953157"
		}
		if d.faults.InvalidIdentity {
			id = "not-a-vcenter-uuid"
		}
		apiType := "VirtualCenter"
		if d.faults.HostAgent {
			apiType = "HostAgent"
		}
		writeJSON(w, map[string]any{"about": map[string]string{"apiType": apiType, "instanceUuid": id}})
	case r.Method == http.MethodPost && r.URL.Path == "/api/session":
		user, pass, ok := r.BasicAuth()
		if !ok || user+":"+pass != d.Credential || d.faults.RejectAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, d.session)
	case r.Header.Get("vmware-api-session-id") != d.session || d.faults.RejectAuth:
		w.WriteHeader(http.StatusUnauthorized)
	case r.Method == http.MethodDelete && r.URL.Path == "/api/session":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == tlsPath:
		if d.faults.Missing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		selected := d.selected
		if d.faults.ChangedVECS {
			selected = d.factory
		}
		writeJSON(w, map[string]string{"cert": string(pki.EncodeCertificatesPEM(selected.Leaf))})
	case r.Method == http.MethodGet && r.URL.Path == roots:
		list := make([]map[string]string, 0, len(d.roots))
		for id := range d.roots {
			list = append(list, map[string]string{"chain": id})
		}
		writeJSON(w, list)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, roots+"/"):
		cert := d.roots[strings.TrimPrefix(r.URL.Path, roots+"/")]
		if cert == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		value := base64.StdEncoding.EncodeToString(cert.Raw)
		if d.faults.PEMRoots {
			value = string(pki.EncodeCertificatesPEM(cert))
		}
		writeJSON(w, map[string]any{"cert_chain": map[string][]string{"cert_chain": {value}}})
	case r.Method == http.MethodPut && r.URL.Path == tlsPath:
		d.replace(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *Double) replace(w http.ResponseWriter, r *http.Request) {
	if d.faults.WriteStatus != 0 {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 2<<20))
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(d.faults.WriteStatus)
		return
	}
	var body struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
		Root string `json:"root_cert"`
	}
	if d.faults.Missing || json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&body) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pair, err := tls.X509KeyPair([]byte(body.Cert), []byte(body.Key))
	certs, parseErr := pki.ParseCertificatesPEM([]byte(body.Cert + body.Root))
	if err != nil || parseErr != nil || slices.ContainsFunc(certs, func(cert *x509.Certificate) bool {
		key, ok := cert.PublicKey.(*rsa.PublicKey)
		return !ok || key.N.BitLen() < 2048 || key.N.BitLen() > 8192
	}) || !slices.Contains(pair.Leaf.DNSNames, PNID) || !d.installed[pki.Fingerprint(pair.Leaf)] && slices.ContainsFunc(d.served.Leaf.DNSNames, func(name string) bool {
		return !slices.ContainsFunc(pair.Leaf.DNSNames, func(candidate string) bool { return strings.EqualFold(candidate, name) })
	}) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if body.Root != "" {
		certs, err := pki.ParseCertificatesPEM([]byte(body.Root))
		if err != nil || len(certs) != 1 || !certs[0].IsCA {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		d.roots[pki.Fingerprint(certs[0])] = certs[0]
	}
	d.writes++
	d.installed[pki.Fingerprint(pair.Leaf)] = true
	if _, data, ok := strings.Cut(body.Key, "\n"); ok {
		marker, _, _ := strings.Cut(data, "\n")
		d.keyMarkers = append(d.keyMarkers, marker)
	}
	d.selected = &pair
	d.activateAt = d.faults.ServeOldUntil
	if d.faults.Downtime > 0 {
		d.outageUntil = d.clk.Now().Add(d.faults.Downtime)
	} else if !d.faults.KeepServingOld && d.activateAt.IsZero() {
		d.served = &pair
	}
	if d.faults.LoseReply {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
