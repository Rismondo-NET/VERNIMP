// Package redfishdouble models the Redfish BMC certificate and reset APIs.
package redfishdouble

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	Manager       = "BMC"
	managerPath   = "/redfish/v1/Managers/" + Manager
	certPath      = managerPath + "/NetworkProtocol/HTTPS/Certificates"
	servicePath   = "/redfish/v1/CertificateService"
	replacePath   = servicePath + "/Actions/CertificateService.ReplaceCertificate"
	resetPath     = managerPath + "/Actions/Manager.Reset"
	hpeCertPath   = managerPath + "/SecurityService/HttpsCert"
	hpeImportPath = hpeCertPath + "/Actions/HpeHttpsCert.ImportCertificate"
)

type Faults struct {
	RejectAuth, LoseReplaceReply, LoseResetReply, KeepServingOld bool
	Missing, WrongIdentity, ForeignAction, UnsafeReset           bool
	InvalidIdentity, RSAOnly                                     bool
	SeveralManagers, SeveralCertificates, ForeignCertificateID   bool
	Enclosure, MissingManagersLink, NoResetAction, PEMChain      bool
	WriteStatus                                                  int
	Downtime                                                     time.Duration
	ServeOldUntil                                                time.Time
}

type Double struct {
	Port       int
	Credential string

	mu              sync.Mutex
	factory         *tls.Certificate
	selected        *tls.Certificate
	served          *tls.Certificate
	explicitReset   bool
	faults          Faults
	reads, writes   int
	resets          int
	clk             clock.Clock
	outageUntil     time.Time
	activateAt      time.Time
	outages         int
	certReads       int
	resetReadCounts []int
	keyMarkers      []string
	lastCertType    string
	lastCertCount   int
	lastKeyFirst    bool
}

func Start(t testing.TB, clk clock.Clock, explicitReset bool) *Double {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Redfish factory"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"bmc.lab.example.test"},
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
	factory := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	var password [16]byte
	if _, err := rand.Read(password[:]); err != nil {
		t.Fatal(err)
	}
	d := &Double{factory: factory, selected: factory, served: factory, explicitReset: explicitReset, clk: clk,
		Credential: "operator:" + hex.EncodeToString(password[:])}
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
				return nil, errors.New("the BMC is rebooting")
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

func (d *Double) Outages() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.outages
}

func (d *Double) CertificateReads() (total int, beforeResets []int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.certReads, slices.Clone(d.resetReadCounts)
}

func (d *Double) KeyMarkers() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.keyMarkers)
}

func (d *Double) ReplacementShape() (string, int, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastCertType, d.lastCertCount, d.lastKeyFirst
}

func (d *Double) Counts() (reads, writes, resets int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads, d.writes, d.resets
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	user, pass, ok := r.BasicAuth()
	if !ok || user+":"+pass != d.Credential || d.faults.RejectAuth {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/":
		id := "fa20d43c-0000-4000-8000-6c741660c97a"
		if d.faults.WrongIdentity {
			id = "c1582ad4-0000-4000-8000-5dcb23083e7c"
		}
		if d.faults.InvalidIdentity {
			id = "not-a-redfish-uuid"
		}
		root := map[string]any{"UUID": id}
		if !d.faults.MissingManagersLink {
			root["Managers"] = linked("/redfish/v1/Managers")
		}
		writeJSON(w, root)
	case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Managers":
		members := []any{linked(managerPath)}
		if d.faults.SeveralManagers {
			members = append(members, linked("/redfish/v1/Managers/other"))
		}
		writeJSON(w, map[string]any{"Members": members})
	case r.Method == http.MethodGet && r.URL.Path == managerPath:
		reset := "GracefulRestart"
		if d.faults.UnsafeReset {
			reset = "ForceRestart"
		}
		managerType := "BMC"
		if d.faults.Enclosure {
			managerType = "EnclosureManager"
		}
		actions := map[string]any{}
		if !d.faults.NoResetAction {
			actions["#Manager.Reset"] = map[string]any{"target": resetPath, "ResetType@Redfish.AllowableValues": []string{reset}}
		}
		writeJSON(w, map[string]any{"Id": Manager, "ManagerType": managerType, "Actions": actions})
	case r.Method == http.MethodGet && r.URL.Path == certPath:
		members := []any{}
		if !d.faults.Missing {
			members = append(members, linked(certPath+"/1"))
			if d.faults.SeveralCertificates {
				members = append(members, linked(certPath+"/2"))
			}
		}
		writeJSON(w, map[string]any{"Members": members})
	case r.Method == http.MethodGet && r.URL.Path == certPath+"/1":
		if d.faults.Missing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		d.certReads++
		id := certPath + "/1"
		if d.faults.ForeignCertificateID {
			id = "/redfish/v1/AccountService/Certificates/1"
		}
		writeJSON(w, map[string]string{"@odata.id": id, "CertificateString": string(pki.EncodeCertificatesPEM(d.selected.Leaf))})
	case r.Method == http.MethodGet && r.URL.Path == servicePath:
		path := replacePath
		if d.faults.ForeignAction {
			path = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"
		}
		advertised := []string{"PEM"}
		if d.faults.PEMChain {
			advertised = append(advertised, "PEMchain")
		}
		writeJSON(w, map[string]any{"Actions": map[string]any{"#CertificateService.ReplaceCertificate": map[string]any{
			"target": path, "CertificateType@Redfish.AllowableValues": advertised,
		}}})
	case r.Method == http.MethodGet && r.URL.Path == hpeCertPath:
		writeJSON(w, map[string]any{"Actions": map[string]any{"#HpeHttpsCert.ImportCertificate": map[string]string{"target": hpeImportPath}}})
	case r.Method == http.MethodPost && (r.URL.Path == replacePath || r.URL.Path == hpeImportPath):
		d.replace(w, r)
	case r.Method == http.MethodPost && r.URL.Path == resetPath:
		d.reset(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *Double) replace(w http.ResponseWriter, r *http.Request) {
	if d.faults.WriteStatus != 0 {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(d.faults.WriteStatus)
		return
	}
	var body struct {
		PEM  string `json:"CertificateString"`
		OEM  string `json:"Certificate"`
		Type string `json:"CertificateType"`
		URI  struct {
			ID string `json:"@odata.id"`
		} `json:"CertificateUri"`
	}
	if d.faults.Missing || json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&body) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	material := body.PEM
	if r.URL.Path == hpeImportPath {
		material = body.OEM
	} else if (body.Type != "PEM" && !(body.Type == "PEMchain" && d.faults.PEMChain)) || !strings.EqualFold(body.URI.ID, certPath+"/1") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pair, err := tls.X509KeyPair([]byte(material), []byte(material))
	if err != nil || d.faults.RSAOnly && pair.Leaf.PublicKeyAlgorithm != x509.RSA {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.writes++
	d.lastCertType = body.Type
	d.lastCertCount = strings.Count(material, "-----BEGIN CERTIFICATE-----")
	d.lastKeyFirst = strings.HasPrefix(material, "-----BEGIN PRIVATE KEY-----")
	if _, key, ok := strings.Cut(material, "-----BEGIN PRIVATE KEY-----\n"); ok {
		d.keyMarkers = append(d.keyMarkers, strings.SplitN(key, "\n", 2)[0])
	}
	d.selected = &pair
	if !d.explicitReset {
		d.activateAfterDowntime()
	}
	if d.faults.LoseReplaceReply {
		drop(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (d *Double) reset(w http.ResponseWriter, r *http.Request) {
	var body struct{ ResetType string }
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body) != nil || body.ResetType != "GracefulRestart" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.resets++
	d.resetReadCounts = append(d.resetReadCounts, d.certReads)
	d.activateAfterDowntime()
	if d.faults.LoseResetReply {
		drop(w)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (d *Double) activateAfterDowntime() {
	d.activateAt = d.faults.ServeOldUntil
	if d.faults.Downtime > 0 {
		d.outageUntil = d.clk.Now().Add(d.faults.Downtime)
	} else if !d.faults.KeepServingOld && d.activateAt.IsZero() {
		d.served = d.selected
	}
}

func drop(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func linked(path string) map[string]string       { return map[string]string{"@odata.id": path} }
func writeJSON(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
