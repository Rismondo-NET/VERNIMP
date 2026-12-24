// Package opnsensedouble models the documented OPNsense API on loopback.
package opnsensedouble

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	Factory = "f000000000001"
	Host    = "127.0.0.1"
	DNSName = "net.lab.example.test"
)

type Faults struct {
	RefuseAuth  bool
	LoseImport  bool
	ApplyOutage bool
	LoseApply   bool
	Stale       string // the named listener keeps serving its old leaf on apply
	Unreadable  string // the named binding cannot be read
	KeyCanary   bool
}

const KeyCanary = "test-only-opnsense-private-field-canary"

type place struct {
	kind, uuid, group, field, get, set, search, apply string
}

var places = []place{
	{"captive-portal", "ab000001-aaaa-4000-8000-000000000001", "zone", "certificate",
		"/api/captiveportal/settings/get_zone", "/api/captiveportal/settings/set_zone",
		"/api/captiveportal/settings/search_zones", "/api/captiveportal/service/reconfigure"},
	{"openvpn", "ab000002-aaaa-4000-8000-000000000002", "instance", "cert",
		"/api/openvpn/instances/get", "/api/openvpn/instances/set", "/api/openvpn/instances/search", "/api/openvpn/service/reconfigure"},
	{"haproxy", "ab000003-aaaa-4000-8000-000000000003", "frontend", "ssl_default_certificate",
		"/api/haproxy/settings/get_frontend", "/api/haproxy/settings/set_frontend",
		"/api/haproxy/settings/search_frontends", "/api/haproxy/service/reconfigure"},
	{"caddy", "ab000004-aaaa-4000-8000-000000000004", "reverse", "CustomCertificate",
		"/api/caddy/reverse_proxy/get_reverse_proxy", "/api/caddy/reverse_proxy/set_reverse_proxy",
		"/api/caddy/reverse_proxy/search_reverse_proxy", "/api/caddy/service/reconfigure"},
}

func UUID(kind string) string {
	for _, p := range places {
		if p.kind == kind {
			return p.uuid
		}
	}
	return ""
}

type item struct {
	uuid, pem, key string
	leaf           *x509.Certificate
	tls            tls.Certificate
}

type Double struct {
	Port, keyCount int
	ServicePorts   map[string]int
	Credential     string
	Pin            string
	FactoryFP      string
	mac            string
	faults         Faults
	mu             sync.Mutex
	leaf, ca       map[string]item
	selected       map[string]string
	serving        map[string]string
	writes         []string
	reads          []string
	outage         int
}

func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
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
	keyPEM, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer keyPEM.Zero()
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	d := &Double{
		mac:        net.HardwareAddr(append([]byte{0x02}, random[:5]...)).String(),
		Credential: "test-key:" + hex.EncodeToString(random[5:]), FactoryFP: pki.Fingerprint(leaf), Pin: pki.SPKIFingerprint(leaf),
		leaf: map[string]item{Factory: {
			uuid: "f0000000-aaaa-4000-8000-000000000001", pem: string(pki.EncodeCertificatesPEM(leaf)), key: string(keyPEM.Reveal()),
			leaf: leaf, tls: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		}},
		ca: map[string]item{}, selected: map[string]string{}, serving: map[string]string{}, ServicePorts: map[string]int{},
	}
	d.Port = d.serve(t, clk, "", http.HandlerFunc(d.handle))
	for _, p := range places {
		d.selected[p.kind], d.serving[p.kind] = Factory, Factory
		if p.kind != "openvpn" {
			d.ServicePorts[p.kind] = d.serve(t, clk, p.kind, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
		}
	}
	return d
}

func (d *Double) serve(t testing.TB, clk clock.Clock, kind string, handler http.Handler) int {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(Host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		ref := Factory
		if kind != "" {
			ref = d.serving[kind]
		}
		entry := d.leaf[ref]
		cert := entry.tls
		cert.Certificate = [][]byte{entry.leaf.Raw}
		issuer := entry.leaf
		for range len(d.ca) {
			var next *x509.Certificate
			for _, candidate := range d.ca {
				if issuer.CheckSignatureFrom(candidate.leaf) == nil {
					next = candidate.leaf
					break
				}
			}
			if next == nil {
				break
			}
			cert.Certificate = append(cert.Certificate, next.Raw)
			issuer = next
		}
		return &cert, nil
	}}
	go func() { _ = server.Serve(tls.NewListener(listener, cfg)) }()
	t.Cleanup(func() { _ = server.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

func (d *Double) Count(methodPath string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, call := range slices.Concat(d.writes, d.reads) {
		if call == methodPath {
			n++
		}
	}
	return n
}

func (d *Double) Selection(kind string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.selected[kind]
}

func (d *Double) Serving(kind string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.serving[kind]
}

func (d *Double) ServeFactory(kind string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.serving[kind] = Factory
}

func respond(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	user, secret, ok := r.BasicAuth()
	if d.faults.RefuseAuth || !ok || user+":"+secret != d.Credential {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if d.outage > 0 {
		d.outage--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		d.writes = append(d.writes, r.Method+" "+r.URL.Path)
	} else if r.Method == http.MethodGet {
		d.reads = append(d.reads, r.Method+" "+r.URL.Path)
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/interfaces/overview/export" {
		respond(w, []map[string]string{{"macaddr_hw": d.mac, "identifier": "lan"}})
		return
	}
	for _, p := range places {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p.search:
			respond(w, map[string]any{"rows": []map[string]string{{"uuid": p.uuid, "description": "Portal " + p.kind, "FromDomain": "portal.example.test"}}, "total": 1})
			return
		case r.Method == http.MethodGet && r.URL.Path == p.get+"/"+p.uuid:
			if d.faults.Unreadable == p.kind {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			options := map[string]map[string]int{"": {"selected": 0}}
			for ref := range d.leaf {
				options[ref] = map[string]int{"selected": 0}
			}
			options[d.selected[p.kind]]["selected"] = 1
			respond(w, map[string]any{p.group: map[string]any{
				p.field: options, "role": map[string]any{"server": map[string]int{"selected": 1}},
			}})
			return
		case r.Method == http.MethodPost && r.URL.Path == p.set+"/"+p.uuid:
			var input map[string]map[string]string
			if json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 1 || len(input[p.group]) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ref := input[p.group][p.field]
			if d.leaf[ref].leaf == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			d.selected[p.kind] = ref
			respond(w, map[string]string{"result": "saved"})
			return
		case r.Method == http.MethodPost && r.URL.Path == p.apply:
			if d.faults.Stale != p.kind || d.selected[p.kind] == Factory {
				d.serving[p.kind] = d.selected[p.kind]
			}
			if d.faults.ApplyOutage {
				d.outage = 2
			}
			if d.faults.LoseApply {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			respond(w, map[string]string{"status": "ok", "result": "ok"})
			return
		}
	}
	for kind, entries := range map[string]map[string]item{"cert": d.leaf, "ca": d.ca} {
		base := "/api/trust/" + kind
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base+"/search":
			phrase := r.URL.Query().Get("searchPhrase")
			if len(phrase) != 13 || r.URL.Query().Get("rowCount") != "1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			rows := make([]map[string]string, 0, 1)
			for ref, value := range entries {
				if phrase != ref {
					continue
				}
				private := value.key
				if d.faults.KeyCanary {
					private = KeyCanary
				}
				rows = append(rows, map[string]string{
					"refid": ref, "uuid": value.uuid, "crt": base64.StdEncoding.EncodeToString([]byte(value.pem)),
					"prv": base64.StdEncoding.EncodeToString([]byte(private)), "prv_payload": private,
				})
			}
			respond(w, map[string]any{"rows": rows, "total": len(rows)})
			return
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/get/"):
			for ref, value := range entries {
				if r.URL.Path == base+"/get/"+value.uuid {
					respond(w, map[string]any{kind: map[string]string{
						"refid": ref, "crt_payload": value.pem, "prv_payload": value.key,
					}})
					return
				}
			}
		case r.Method == http.MethodPost && r.URL.Path == base+"/add":
			d.add(w, r, kind, entries)
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func (d *Double) add(w http.ResponseWriter, r *http.Request, kind string, entries map[string]item) {
	var body map[string]struct {
		RefID  string `json:"refid"`
		PEM    string `json:"crt_payload"`
		Key    string `json:"prv_payload"`
		Action string `json:"action"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	v := body[kind]
	certs, err := pki.ParseCertificatesPEM([]byte(v.PEM))
	if err != nil || len(certs) != 1 || v.RefID == "" || entries[v.RefID].uuid != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	item := item{pem: v.PEM, key: v.Key, leaf: certs[0]}
	if kind == "cert" {
		item.tls, err = tls.X509KeyPair([]byte(v.PEM), []byte(v.Key))
		if err != nil || v.Action != "import" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	} else if v.Action != "existing" || !item.leaf.IsCA || v.Key != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.keyCount++
	item.uuid = fmt.Sprintf("ee000000-aaaa-4000-8000-%012x", d.keyCount)
	entries[v.RefID] = item
	if kind == "cert" && d.faults.LoseImport {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	respond(w, map[string]string{"result": "saved", "uuid": item.uuid})
}
