// Package flytimpdouble provides a loopback double of the API with which
// FLYTIMP and STYRIMP take their console certificate. API and console share one TLS listener,
// which changes its certificate without a restart, as FLYTIMP does.
package flytimpdouble

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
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
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ActionRead  = "platform-certificate:read"
	ActionWrite = "platform-certificate:write"
)

// Faults changes how the double reacts to later requests.
type Faults struct {
	// Old: a FLYTIMP without these routes.
	Old bool
	// NotManaged: the installation has no HTTPS listener of its own.
	NotManaged bool
	// Busy and Running refuse this many deliveries.
	Busy, Running int
	// RateLimited refuses this many requests with 429.
	RateLimited int
	// LostRequest drops this many deliveries before anything is read from
	// them. LostAnswer drops the connection after the delivery has ended.
	LostRequest, LostAnswer int
	// Accepted answers this many deliveries with 202 and finishes them only
	// after Polls requests for the outcome.
	Accepted, Polls int
	// State and Code end the next delivery as restored or failed.
	State, Code string
	// SavedDiffers: the pair on the disk of a STYRIMP is not the one it serves.
	SavedDiffers bool
	// WebStatus: the web server in front of the API answers the next delivery
	// with this status and no code, after the API has it for 502.
	WebStatus int
	// Proxy: a system in front of FLYTIMP answers with its own certificate.
	Proxy bool
}

// Counts records what the double was asked to do.
type Counts struct{ Reads, Deliveries, Installs, Outcomes int }

type deployment struct {
	ID          string    `json:"deploymentId"`
	State       string    `json:"state"`
	Code        string    `json:"code"`
	Fingerprint string    `json:"fingerprint"`
	Previous    string    `json:"previousFingerprint"`
	Updated     time.Time `json:"updatedAt"`

	expected string
	next     *tls.Certificate
	end      deploymentEnd
	polls    int
}

type deploymentEnd struct{ state, code string }

// Double is one FLYTIMP console.
type Double struct {
	Host       string
	Port       int
	Credential string // generated for this in-process double

	path        string // of the certificate API
	clk         clock.Clock
	mu          sync.Mutex
	external    string
	styrimp     bool
	instance    string
	hostname    string
	actions     []string
	expires     time.Time
	served      *tls.Certificate
	proxy       *tls.Certificate
	first       *tls.Certificate
	deployments []*deployment
	faults      Faults
	counts      Counts
	sensitive   []string
	hold        chan struct{}
	held        chan struct{}
	beforeWrite func()
}

// Start runs a FLYTIMP console for hostname with a self-signed certificate.
func Start(t testing.TB, clk clock.Clock, hostname string) *Double {
	t.Helper()
	return start(t, clk, hostname, "/api/automation/v1/platform-certificate", "pfa_")
}

// StartSTYRIMP runs a STYRIMP console: the same contract at another path, with
// other tokens and, after SetExternal, a second host name.
func StartSTYRIMP(t testing.TB, clk clock.Clock, hostname string) *Double {
	t.Helper()
	d := start(t, clk, hostname, "/api/v1/platform-certificate", "stycert_")
	d.styrimp = true
	return d
}

func start(t testing.TB, clk clock.Clock, hostname, path, token string) *Double {
	t.Helper()
	d := &Double{path: path, Host: "127.0.0.1", clk: clk, hostname: hostname, instance: UUID(t),
		actions: []string{ActionRead, ActionWrite}, expires: clk.Now().Add(365 * 24 * time.Hour).UTC().Truncate(time.Second)}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	d.Credential = token + UUID(t) + "." + base64.RawURLEncoding.EncodeToString(secret)
	d.first, d.proxy = selfSigned(t, clk, hostname), selfSigned(t, clk, hostname)
	d.served = d.first
	l, err := net.Listen("tcp", net.JoinHostPort(d.Host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	d.Port = l.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: http.HandlerFunc(d.handle), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.certificate}))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return d
}

// UUID returns a random version 4 UUID.
func UUID(t testing.TB) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func selfSigned(t testing.TB, clk clock.Clock, hostname string) *tls.Certificate {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	return signed(t, clk, hostname, key)
}

func signed(t testing.TB, clk clock.Clock, hostname string, key crypto.Signer) *tls.Certificate {
	t.Helper()
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "FLYTIMP setup"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if hostname != "" {
		tpl.DNSNames = []string{hostname}
	}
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
	if d.faults.Proxy {
		return d.proxy, nil
	}
	return d.served, nil
}

func (d *Double) locked(f func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f()
}

// Address is host:port of the console.
func (d *Double) Address() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

// FactoryPin and FactoryFingerprint describe the first, self-signed certificate.
func (d *Double) FactoryPin() string         { return pki.SPKIFingerprint(d.first.Leaf) }
func (d *Double) FactoryFingerprint() string { return pki.Fingerprint(d.first.Leaf) }

// ProxyPin is the pin of the certificate served with Faults.Proxy.
func (d *Double) ProxyPin() string { return pki.SPKIFingerprint(d.proxy.Leaf) }

// CurrentPin and CurrentFingerprint describe what the console serves now.
func (d *Double) CurrentPin() (pin string) {
	d.locked(func() { pin = pki.SPKIFingerprint(d.served.Leaf) })
	return pin
}

func (d *Double) CurrentFingerprint() (fp string) {
	d.locked(func() { fp = pki.Fingerprint(d.served.Leaf) })
	return fp
}

// Counts returns what was asked so far.
func (d *Double) Counts() (c Counts) {
	d.locked(func() { c = d.counts })
	return c
}

// Instance is the instance ID.
func (d *Double) Instance() (id string) {
	d.locked(func() { id = d.instance })
	return id
}

// IDs lists the deployment IDs in the order they were first accepted.
func (d *Double) IDs() (ids []string) {
	d.locked(func() {
		for _, x := range d.deployments {
			ids = append(ids, x.ID)
		}
	})
	return ids
}

// Sensitive lists the passwords, PFX files and key material the double received.
func (d *Double) Sensitive() (out []string) {
	d.locked(func() { out = slices.Clone(d.sensitive) })
	return out
}

func (d *Double) SetFaults(f Faults)           { d.locked(func() { d.faults = f }) }
func (d *Double) SetInstance(id string)        { d.locked(func() { d.instance = id }) }
func (d *Double) SetHostname(name string)      { d.locked(func() { d.hostname = name }) }
func (d *Double) SetExternal(name string)      { d.locked(func() { d.external = name }) }
func (d *Double) SetActions(actions ...string) { d.locked(func() { d.actions = actions }) }
func (d *Double) SetExpiry(at time.Time)       { d.locked(func() { d.expires = at }) }

// BeforeWrite runs f once when the next delivery arrives, before it is checked.
func (d *Double) BeforeWrite(f func()) { d.locked(func() { d.beforeWrite = f }) }

// Replace changes the certificate as an administrator of FLYTIMP would who
// keeps the private key, so that a pinned connection still accepts it.
func (d *Double) Replace(t testing.TB) {
	d.locked(func() { d.served = signed(t, d.clk, d.hostname, d.served.PrivateKey.(crypto.Signer)) })
}

// Hold makes the next delivery wait in the state installing. arrived is closed
// when it does; release lets it finish.
func (d *Double) Hold() (arrived <-chan struct{}, release func()) {
	hold, held := make(chan struct{}), make(chan struct{})
	d.locked(func() { d.hold, d.held = hold, held })
	return held, sync.OnceFunc(func() { close(hold) })
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+d.Credential {
		refuse(w, http.StatusUnauthorized, "Invalid or expired automation credential", "")
		return
	}
	d.mu.Lock()
	limited, old, actions := d.faults.RateLimited > 0, d.faults.Old, d.actions
	if limited {
		d.faults.RateLimited--
	}
	d.mu.Unlock()
	if limited {
		w.Header().Set("Retry-After", "60")
		refuse(w, http.StatusTooManyRequests, "Automation request limit reached", "")
		return
	}
	id, one := strings.CutPrefix(r.URL.Path, d.path+"/deployments/")
	need, serve := "", http.HandlerFunc(nil)
	switch {
	case old || r.URL.RawQuery != "":
	case r.Method == http.MethodGet && r.URL.Path == d.path:
		need, serve = ActionRead, d.read
	case r.Method == http.MethodGet && one:
		need, serve = ActionRead, func(w http.ResponseWriter, _ *http.Request) { d.outcome(w, id) }
	case r.Method == http.MethodPost && r.URL.Path == d.path+"/deployments":
		need, serve = ActionWrite, d.deliver
	}
	switch {
	case serve == nil:
		refuse(w, http.StatusNotFound, "Unknown automation API operation", "")
	case !slices.Contains(actions, need):
		refuse(w, http.StatusForbidden, "Credential does not allow this action", "")
	default:
		serve(w, r)
	}
}

func (d *Double) read(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.counts.Reads++
	if d.faults.NotManaged {
		refuse(w, http.StatusConflict, "This installation has no HTTPS listener of its own", "HTTPS_NOT_MANAGED")
		return
	}
	if d.styrimp && d.hostname == "" {
		refuse(w, http.StatusConflict, "Configure the console host name before deploying", "HOSTNAME_NOT_SET")
		return
	}
	var chain []*x509.Certificate
	for _, der := range d.served.Certificate {
		c, _ := x509.ParseCertificate(der)
		chain = append(chain, c)
	}
	var latest any
	if n := len(d.deployments); n > 0 {
		latest = d.deployments[n-1]
	}
	answer := map[string]any{
		"instanceId": d.instance, "platformVersion": "0.57.0", "hostname": d.hostname, "port": d.Port,
		"certificate": map[string]any{"fingerprint": pki.Fingerprint(chain[0]), "notBefore": chain[0].NotBefore, "notAfter": chain[0].NotAfter,
			"dnsNames": chain[0].DNSNames, "chain": string(pki.EncodeCertificatesPEM(chain...))},
		"deployment": latest, "credential": map[string]any{"expiresAt": d.expires, "actions": d.actions},
	}
	if d.external != "" {
		answer["externalHostname"] = d.external
	}
	respond(w, http.StatusOK, answer)
}

func (d *Double) find(id string) *deployment {
	for _, x := range d.deployments {
		if x.ID == id {
			return x
		}
	}
	return nil
}

func (d *Double) outcome(w http.ResponseWriter, id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.counts.Outcomes++
	x := d.find(id)
	if x == nil {
		refuse(w, http.StatusNotFound, "Deployment not found", "DEPLOYMENT_NOT_FOUND")
		return
	}
	if x.State == "installing" && d.hold == nil {
		if x.polls--; x.polls < 0 {
			d.finish(x)
		}
	}
	respond(w, http.StatusOK, x)
}

// finish ends an accepted deployment. The caller holds the lock.
func (d *Double) finish(x *deployment) {
	x.State, x.Code, x.Updated = "installed", "", d.clk.Now().UTC()
	if x.end.state != "" {
		x.State, x.Code = x.end.state, x.end.code
		return
	}
	d.served = x.next
	d.counts.Installs++
}

func (d *Double) deliver(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.counts.Deliveries++
	before := d.beforeWrite
	d.beforeWrite = nil
	lost := d.faults.LostRequest > 0
	if lost {
		d.faults.LostRequest--
	}
	web := d.faults.WebStatus
	d.faults.WebStatus = 0
	d.mu.Unlock()
	if web != 0 && web != http.StatusBadGateway {
		refuse(w, web, "The web server refused the request", "")
		return
	}
	if before != nil {
		before()
	}
	if lost {
		panic(http.ErrAbortHandler)
	}
	var body struct {
		DeploymentID        string `json:"deploymentId"`
		ExpectedFingerprint string `json:"expectedFingerprint"`
		Fingerprint         string `json:"fingerprint"`
		PFX                 string `json:"pfx"`
		Password            string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.More() || len(body.DeploymentID) != 36 || len(body.ExpectedFingerprint) != 64 || len(body.Fingerprint) != 64 || body.Password == "" {
		refuse(w, http.StatusBadRequest, "Invalid request body", "")
		return
	}
	next, reason := d.open(body.PFX, body.Password)

	d.mu.Lock()
	if x := d.find(body.DeploymentID); x != nil {
		defer d.mu.Unlock()
		if x.Fingerprint != body.Fingerprint || x.expected != body.ExpectedFingerprint {
			refuse(w, http.StatusConflict, "This deployment ID was used for another certificate", "DEPLOYMENT_CONFLICT")
			return
		}
		respond(w, http.StatusOK, x)
		return
	}
	running := slices.ContainsFunc(d.deployments, func(x *deployment) bool { return x.State == "installing" })
	status, message, code := 0, "", ""
	switch {
	case d.faults.NotManaged:
		status, message, code = http.StatusConflict, "This installation has no HTTPS listener of its own", "HTTPS_NOT_MANAGED"
	case d.faults.Busy > 0:
		d.faults.Busy--
		status, message, code = http.StatusConflict, "An update is running", "PLATFORM_BUSY"
	case running || d.faults.Running > 0:
		d.faults.Running = max(d.faults.Running-1, 0)
		status, message, code = http.StatusConflict, "Another deployment is running", "DEPLOYMENT_RUNNING"
	case d.hostname == "":
		status, message, code = http.StatusConflict, "Set the Console HTTPS address first", "HOSTNAME_NOT_SET"
	case next == nil:
		status, message, code = http.StatusUnprocessableEntity, reason, "CERTIFICATE_INVALID"
	case pki.Fingerprint(next.Leaf) != body.Fingerprint:
		status, message, code = http.StatusUnprocessableEntity, "The certificate does not have the stated fingerprint", "FINGERPRINT_MISMATCH"
	case next.Leaf.VerifyHostname(d.hostname) != nil, d.external != "" && next.Leaf.VerifyHostname(d.external) != nil:
		status, message, code = http.StatusUnprocessableEntity, "The certificate does not cover the console host name", "HOSTNAME_MISMATCH"
	}
	served := pki.Fingerprint(d.served.Leaf)
	if code == "" && (d.faults.SavedDiffers || served != body.Fingerprint && served != body.ExpectedFingerprint) {
		status, message, code = http.StatusConflict, "The console serves another certificate", "CERTIFICATE_CHANGED"
	}
	if code != "" {
		d.mu.Unlock()
		refuse(w, status, message, code)
		return
	}
	x := &deployment{ID: body.DeploymentID, State: "installing", Fingerprint: body.Fingerprint, Previous: served, expected: body.ExpectedFingerprint,
		Updated: d.clk.Now().UTC(), next: next, end: deploymentEnd{d.faults.State, d.faults.Code}, polls: d.faults.Polls}
	d.faults.State, d.faults.Code = "", ""
	d.deployments = append(d.deployments, x)
	if len(d.deployments) > 20 {
		d.deployments = d.deployments[1:]
	}
	if served == body.Fingerprint {
		x.State = "installed"
	}
	hold, held := d.hold, d.held
	d.held = nil
	accepted := d.faults.Accepted > 0
	if accepted {
		d.faults.Accepted--
	}
	lostAnswer := d.faults.LostAnswer > 0
	if lostAnswer {
		d.faults.LostAnswer--
	}
	d.mu.Unlock()
	if hold != nil && held != nil {
		close(held)
		<-hold
		d.locked(func() { d.hold = nil })
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	status = http.StatusAccepted
	if !accepted && x.State == "installing" {
		d.finish(x)
	}
	if x.State != "installing" {
		status = http.StatusOK
	}
	if lostAnswer {
		panic(http.ErrAbortHandler)
	}
	if web != 0 {
		refuse(w, web, "The API did not answer", "")
		return
	}
	respond(w, status, x)
}

// open reads the PFX file as FLYTIMP does and reports why it refuses one.
func (d *Double) open(encoded, password string) (*tls.Certificate, string) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) > 1<<20 {
		return nil, "The PFX file could not be read"
	}
	secret := vault.SecretString(password)
	defer secret.Zero()
	key, bundle, err := pki.DecodePFX(raw, secret)
	if err != nil {
		return nil, "The PFX file or its password is not valid"
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "The private key type is not supported"
	}
	d.locked(func() {
		d.sensitive = append(d.sensitive, password, encoded, base64.StdEncoding.EncodeToString(pkcs8), hex.EncodeToString(pkcs8))
	})
	if pki.KeyMatchesCertificate(key, bundle.Leaf) != nil {
		return nil, "The private key does not belong to the certificate"
	}
	if len(bundle.Chain) == 0 && !bytes.Equal(bundle.Leaf.RawIssuer, bundle.Leaf.RawSubject) {
		return nil, "The certificate chain is not complete"
	}
	out := &tls.Certificate{Certificate: [][]byte{bundle.Leaf.Raw}, PrivateKey: key, Leaf: bundle.Leaf}
	below := bundle.Leaf
	for _, c := range bundle.Chain {
		if below.CheckSignatureFrom(c) != nil {
			return nil, "The certificate chain is not in order"
		}
		out.Certificate, below = append(out.Certificate, c.Raw), c
	}
	return out, ""
}

func refuse(w http.ResponseWriter, status int, message, code string) {
	body := map[string]string{"error": message}
	if code != "" {
		body["code"] = code
	}
	respond(w, status, body)
}

func respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
