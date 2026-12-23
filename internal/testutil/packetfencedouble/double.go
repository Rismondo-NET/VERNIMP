// Package packetfencedouble provides loopback PacketFence certificate and service APIs.
package packetfencedouble

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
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
	Host    = "127.0.0.1"
	DNSName = "net.lab.example.test"
)

type Faults struct {
	RefuseAuth     bool
	Cluster        bool
	ClusterServers bool
	LoseUpload     bool
	RefuseUpload   bool // answers uploads with 422 and changes nothing
	DropChain      bool // keeps only the leaf of an upload
	HideChain      bool // does not report the intermediates it holds
	HideChainAfter bool // stops reporting them with the next upload
	ResetUploads   int  // uploads that end with a closed connection and change nothing
	FailReads      int  // requests answered with 503 after an upload that took effect
	RestartDrops   bool
	RestartDelay   int // number of status responses that keep the old PID
	StalePortal    bool
}

type Double struct {
	Port, PortalPort int
	Credential       string
	Pin, FactoryFP   string
	radiusCA         string
	token            string
	uuid             string
	mu               sync.Mutex
	faults           Faults
	writes           []string
	outage           int
	configured       map[string]tls.Certificate
	serving          map[string]tls.Certificate
	factory          tls.Certificate
	pids             map[string]int
	pending          map[string]int
}

func Start(t testing.TB, clk clock.Clock, radiusCA string) *Double {
	t.Helper()
	key, err := pki.GenerateKey(pki.RSA3072)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{DNSName}, IPAddresses: []net.IP{net.ParseIP(Host)},
		NotBefore: clk.Now().Add(-time.Hour), NotAfter: clk.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	var random [64]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	d := &Double{
		Credential: "test-webservices:" + hex.EncodeToString(random[:16]), token: hex.EncodeToString(random[16:32]),
		uuid: hex.EncodeToString(random[32:]), radiusCA: radiusCA, Pin: pki.SPKIFingerprint(leaf), FactoryFP: pki.Fingerprint(leaf),
		configured: map[string]tls.Certificate{"http": cert, "radius": cert},
		serving:    map[string]tls.Certificate{"api-frontend": cert, "haproxy-portal": cert, "haproxy-admin": cert, "radiusd-auth": cert},
		pids:       map[string]int{"api-frontend": 1001, "haproxy-admin": 1002, "haproxy-portal": 1003, "radiusd-auth": 1004},
		pending:    make(map[string]int),
		factory:    cert,
	}
	d.Port = d.serve(t, clk, "api-frontend", http.HandlerFunc(d.handle))
	d.PortalPort = d.serve(t, clk, "haproxy-portal", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	return d
}

func (d *Double) serve(t testing.TB, clk clock.Clock, service string, handler http.Handler) int {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(Host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		cert := d.serving[service]
		return &cert, nil
	}}
	go func() { _ = server.Serve(tls.NewListener(listener, cfg)) }()
	t.Cleanup(func() { _ = server.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

func (d *Double) SetFaults(faults Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = faults
}

func (d *Double) Writes() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.writes)
}

func (d *Double) Fingerprint(kind string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.configured[kind].Leaf)
}

func (d *Double) ServingFingerprint(service string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return pki.Fingerprint(d.serving[service].Leaf)
}

func (d *Double) ServeFactory(service string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.serving[service] = d.factory
}

func (d *Double) finishRestart(service string) {
	d.pids[service] += 1000
	switch {
	case service == "radiusd-auth":
		d.serving[service] = d.configured["radius"]
	case service != "haproxy-portal" || !d.faults.StalePortal:
		d.serving[service] = d.configured["http"]
	}
}

func respond(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

const certBase = "/api/v1/config/certificate/"

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.outage > 0 {
		d.outage--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/login" {
		var input struct{ Username, Password string }
		if d.faults.RefuseAuth || json.NewDecoder(r.Body).Decode(&input) != nil || input.Username+":"+input.Password != d.Credential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		respond(w, map[string]string{"token": d.token})
		return
	}
	if r.Header.Get("Authorization") != d.token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/system_summary":
		respond(w, map[string]string{"uuid": d.uuid, "hostname": DNSName})
		return
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/cluster/config":
		item := map[string]any{}
		if d.faults.Cluster {
			item["CLUSTER"] = map[string]string{"management_ip": "192.0.2.6"}
		}
		respond(w, map[string]any{"item": item})
		return
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/cluster/servers":
		items := []any{}
		if d.faults.ClusterServers {
			items = append(items, map[string]string{"hostname": "standby.lab.example.test"})
		}
		respond(w, map[string]any{"items": items})
		return
	}
	if r.Method != http.MethodGet {
		d.writes = append(d.writes, r.Method+" "+r.URL.Path)
	}
	for _, kind := range []string{"http", "radius"} {
		base := certBase + kind
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base:
			resp := map[string]any{"certificate": string(pki.EncodeCertificatesPEM(d.configured[kind].Leaf)), "lets_encrypt": false}
			if !d.faults.HideChain {
				resp["intermediate_cas"] = intermediates(d.configured[kind])
			}
			if kind == "radius" {
				resp["ca"] = d.radiusCA
			}
			respond(w, resp)
			return
		case r.Method == http.MethodGet && r.URL.Path == base+"/info":
			respond(w, map[string]any{"cert_key_match": map[string]any{"success": true}, "chain_is_valid": map[string]any{"success": true}})
			return
		case r.Method == http.MethodPut && r.URL.Path == base:
			d.upload(w, r, kind)
			return
		}
	}
	if servicePath, ok := strings.CutPrefix(r.URL.Path, "/api/v1/service/"); ok {
		service, action, found := strings.Cut(servicePath, "/")
		if pid := d.pids[service]; found && pid > 0 {
			switch {
			case r.Method == http.MethodGet && action == "status":
				if left, exists := d.pending[service]; exists {
					if left == 0 {
						d.finishRestart(service)
						delete(d.pending, service)
						pid = d.pids[service]
					} else {
						d.pending[service]--
					}
				}
				respond(w, map[string]any{"id": service, "pid": pid, "alive": 1, "enabled": 1, "managed": 1})
				return
			case r.Method == http.MethodPost && action == "restart":
				if d.faults.RestartDelay > 0 {
					d.pending[service] = d.faults.RestartDelay
					w.WriteHeader(http.StatusAccepted)
					return
				}
				d.finishRestart(service)
				if d.faults.RestartDrops {
					d.outage = 2
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				respond(w, map[string]int{"restart": 1, "pid": d.pids[service]})
				return
			}
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func intermediates(cert tls.Certificate) []string {
	out := []string{}
	for _, der := range cert.Certificate[1:] {
		out = append(out, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	}
	return out
}

// ForgetChain leaves only the leaf in one certificate file, as an edit by hand
// would, and loads it into the services.
func (d *Double) ForgetChain(kind string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cert := d.configured[kind]
	cert.Certificate = cert.Certificate[:1]
	d.configured[kind] = cert
	for service := range d.serving {
		if (service == "radiusd-auth") == (kind == "radius") {
			d.serving[service] = cert
		}
	}
}

// ChainLength counts the certificates in one certificate file.
func (d *Double) ChainLength(kind string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.configured[kind].Certificate)
}

func (d *Double) upload(w http.ResponseWriter, r *http.Request, kind string) {
	var input struct {
		Cert           string   `json:"certificate"`
		PrivateKey     string   `json:"private_key"`
		IntermediateCA []string `json:"intermediate_cas"`
		CA             string   `json:"ca"`
	}
	if r.URL.RawQuery != "check_chain=enabled" || json.NewDecoder(r.Body).Decode(&input) != nil ||
		kind == "radius" && input.CA != d.radiusCA || kind == "http" && input.CA != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	cert, err := tls.X509KeyPair([]byte(input.Cert+strings.Join(input.IntermediateCA, "")), []byte(input.PrivateKey))
	if err != nil || !strings.HasPrefix(input.PrivateKey, "-----BEGIN RSA PRIVATE KEY-----") || cert.Leaf == nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	if d.faults.RefuseUpload {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	if d.faults.ResetUploads > 0 {
		d.faults.ResetUploads--
		panic(http.ErrAbortHandler)
	}
	if d.faults.DropChain {
		cert.Certificate = cert.Certificate[:1]
	}
	d.configured[kind] = cert
	d.outage, d.faults.FailReads = d.faults.FailReads, 0
	d.faults.HideChain = d.faults.HideChain || d.faults.HideChainAfter
	if d.faults.LoseUpload {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	respond(w, map[string]any{})
}
