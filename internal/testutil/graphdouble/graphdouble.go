// Package graphdouble is a loopback-only OAuth, Graph beta and serving-edge double.
package graphdouble

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testID(i int) string { return fmt.Sprintf("%08x-aaaa-4000-8000-%012x", i, i) }

var jwt = base64.RawURLEncoding

type Application struct {
	ID, AppID, PrincipalID, Name, Host string
	Owned                              bool
	FailShape                          string // missing, renamed, or malformed
	current, old                       *tls.Certificate
	servesAt                           time.Time
	hideSelection                      bool
}

type Options struct {
	Delay                         time.Duration
	LostAnswer, DenyPatch, Shared bool
	StaleAfterError               bool   // first upload is applied but Graph replies 503 and reports the previous selection
	Shape                         string // applied to the first owned application before any write
	Redirect                      string
	BadContinuation               string
	Throttle                      int
	RetryAfter                    string
}

type Double struct {
	mu                                            sync.Mutex
	clk                                           clock.Clock
	options                                       Options
	Tenant, Client, Principal                     string
	Apps                                          []Application // immutable fixture metadata after Start
	Origins                                       map[string]string
	Endpoints                                     map[string]string
	Roots                                         *x509.CertPool
	certs                                         []*x509.Certificate
	tokenRefusal                                  int
	identityTenant, identityClient                string
	denyApplication                               string
	failBeforeApply                               string
	staleUpload                                   int
	publishReads                                  map[string]int
	patchReads                                    map[string][]int
	tokenServer, graphServer                      *httptest.Server
	entries                                       []*Application
	seen                                          map[string]int64
	tokens                                        map[string]int64
	hmacKey                                       [32]byte
	attempts, uploads, tokenCalls, principalLists int
	canaries                                      []string
}

func Start(t testing.TB, clk clock.Clock, o Options) *Double {
	t.Helper()
	d := &Double{clk: clk, options: o, Tenant: testID(1), Client: testID(2), Principal: testID(3), Roots: x509.NewCertPool(), Origins: map[string]string{}, Endpoints: map[string]string{}, seen: map[string]int64{}, tokens: map[string]int64{}}
	if _, err := rand.Read(d.hmacKey[:]); err != nil {
		t.Fatal(err)
	}
	for i, host := range []string{"one.lab.example.test", "two.lab.example.test", "three.lab.example.test"} {
		a := &Application{ID: testID(10 + i), AppID: testID(20 + i), PrincipalID: testID(30 + i), Name: fmt.Sprintf("Published app %d", i+1), Host: host, Owned: i != 1}
		if i == 0 {
			a.FailShape = o.Shape
		}
		a.old = makeLeaf(t, clk, host, i+1)
		a.current = a.old
		d.entries = append(d.entries, a)
		d.Apps = append(d.Apps, Application{ID: a.ID, AppID: a.AppID, PrincipalID: a.PrincipalID, Name: a.Name, Host: a.Host, Owned: a.Owned})
		edge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		edge.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			if h.ServerName != a.Host {
				return nil, fmt.Errorf("unexpected TLS server name")
			}
			if clk.Now().Before(a.servesAt) {
				return a.old, nil
			}
			return a.current, nil
		}}
		edge.StartTLS()
		t.Cleanup(edge.Close)
		d.Endpoints[host] = edge.Listener.Addr().String()
	}
	d.mu.Lock()
	d.tokenServer = httptest.NewTLSServer(http.HandlerFunc(d.token))
	d.graphServer = httptest.NewTLSServer(http.HandlerFunc(d.graph))
	d.mu.Unlock()
	t.Cleanup(d.tokenServer.Close)
	t.Cleanup(d.graphServer.Close)
	for host, s := range map[string]*httptest.Server{"login.microsoftonline.com": d.tokenServer, "graph.microsoft.com": d.graphServer} {
		d.Origins[host] = s.URL
		d.Roots.AddCert(s.Certificate())
	}
	return d
}

func makeLeaf(t testing.TB, clk clock.Clock, host string, n int) *tls.Certificate {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	cert := x509.Certificate{SerialNumber: big.NewInt(int64(n)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 60), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: key}
}

func (d *Double) Register(cert *x509.Certificate) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cert == nil {
		d.certs = nil
		return
	}
	d.certs = append(d.certs, cert)
}

func (d *Double) RefuseSignIn(code int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tokenRefusal = code
}

func (d *Double) ChangeTokenIdentity(tenant, client bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if tenant {
		d.identityTenant = testID(110)
	}
	if client {
		d.identityClient = testID(111)
	}
}

func (d *Double) MovePublishedHost(id, host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.entries {
		if a.ID == id {
			a.Host = host
		}
	}
}

func (d *Double) FailPatchFor(id string, terminal bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if terminal {
		d.denyApplication = id
	} else {
		d.failBeforeApply = id
	}
}

func (d *Double) HideNextUploadAfterError() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.staleUpload = d.uploads + 1
}

func (d *Double) ReadsBeforePatches(id string) []int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]int(nil), d.patchReads[id]...)
}

func (d *Double) ShowCurrentSelections() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.entries {
		a.hideSelection = false
	}
}

func (d *Double) PublishingReads(appID string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.publishReads[appID]
}

func (d *Double) Counts() (attempts, uploads, tokenCalls, listCalls int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.attempts, d.uploads, d.tokenCalls, d.principalLists
}

// Canaries returns generated secrets known to the double for leak-scan tests.
// Do not print them in a test failure.
func (d *Double) Canaries() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.canaries...)
}

func (d *Double) Thumbprint(id string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.entries {
		if a.ID == id {
			return entra.Thumbprint(a.current.Leaf)
		}
	}
	return ""
}

func jsonResponse(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (d *Double) acceptsAssertion(assertion string) bool {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return false
	}
	header, err := jwt.DecodeString(parts[0])
	if err != nil {
		return false
	}
	payload, err := jwt.DecodeString(parts[1])
	if err != nil {
		return false
	}
	sig, err := jwt.DecodeString(parts[2])
	if err != nil {
		return false
	}
	var h struct {
		Alg   string `json:"alg"`
		Thumb string `json:"x5t#S256"`
	}
	var c struct {
		Iss, Sub, Aud, JTI string
		Nbf, Iat, Exp      int64
	}
	if json.Unmarshal(header, &h) != nil || json.Unmarshal(payload, &c) != nil {
		return false
	}
	now := d.clk.Now().Unix()
	var public *rsa.PublicKey
	for _, cert := range d.certs {
		thumb := sha256.Sum256(cert.Raw)
		if h.Thumb == jwt.EncodeToString(thumb[:]) {
			public, _ = cert.PublicKey.(*rsa.PublicKey)
			break
		}
	}
	audience := d.tokenServer.URL + "/" + d.Tenant + "/oauth2/v2.0/token"
	if public == nil || h.Alg != "PS256" || c.Iss != d.Client || c.Sub != d.Client || c.Aud != audience || c.Exp <= now || c.Exp-now > 300 || c.Nbf > now || c.Iat > now || c.JTI == "" {
		return false
	}
	for id, exp := range d.seen {
		if exp <= now {
			delete(d.seen, id)
		}
	}
	if _, seen := d.seen[c.JTI]; seen {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPSS(public, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
		return false
	}
	d.seen[c.JTI] = c.Exp
	return true
}

func (d *Double) token(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tokenCalls++
	if r.Method != http.MethodPost || r.URL.Path != "/"+d.Tenant+"/oauth2/v2.0/token" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
		w.WriteHeader(404)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	if r.ParseForm() != nil || len(r.PostForm) != 5 || r.PostForm.Get("scope") != "https://graph.microsoft.com/.default" || r.PostForm.Get("grant_type") != "client_credentials" ||
		r.PostForm.Get("client_id") != d.Client || r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		tokenError(w, "invalid_request", 900144)
		return
	}
	if d.tokenRefusal != 0 {
		code := "invalid_client"
		if d.tokenRefusal == 70011 {
			code = "invalid_scope"
		}
		tokenError(w, code, d.tokenRefusal)
		return
	}
	if !d.acceptsAssertion(r.PostForm.Get("client_assertion")) {
		tokenError(w, "invalid_client", 700027)
		return
	}
	tenant, client := d.Tenant, d.Client
	if d.identityTenant != "" {
		tenant = d.identityTenant
	}
	if d.identityClient != "" {
		client = d.identityClient
	}
	exp := d.clk.Now().Add(time.Hour).Unix()
	claims, _ := json.Marshal(map[string]any{"tid": tenant, "appid": client, "oid": d.Principal, "exp": exp, "seq": d.tokenCalls})
	unsigned := jwt.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + jwt.EncodeToString(claims)
	mac := hmac.New(sha256.New, d.hmacKey[:])
	_, _ = mac.Write([]byte(unsigned))
	token := unsigned + "." + jwt.EncodeToString(mac.Sum(nil))
	d.tokens[token] = exp
	d.canaries = append(d.canaries, token, r.PostForm.Get("client_assertion"))
	jsonResponse(w, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600})
}

func (d *Double) graph(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || d.tokens[token] <= d.clk.Now().Unix() {
		w.WriteHeader(401)
		return
	}
	if d.options.Redirect != "" {
		http.Redirect(w, r, d.options.Redirect, http.StatusTemporaryRedirect)
		return
	}
	p := r.URL.Path
	switch r.Method {
	case http.MethodGet:
		if p == "/beta/servicePrincipals" && r.URL.Query().Get("$filter") == "appId eq '"+d.Client+"'" {
			jsonResponse(w, map[string]any{"value": []map[string]any{{"id": d.Principal, "appId": d.Client}}})
			return
		}
		if p == "/beta/servicePrincipals" {
			d.principalLists++
			if d.options.Throttle > 0 {
				d.options.Throttle--
				w.Header().Set("Retry-After", d.options.RetryAfter)
				w.WriteHeader(429)
				return
			}
			start := 0
			if cursor := r.URL.Query().Get("$skiptoken"); cursor != "" {
				if cursor == "second" {
					start = 1
				} else {
					w.WriteHeader(400)
					return
				}
			}
			value := []map[string]any{}
			for _, a := range d.entries[start:] {
				value = append(value, map[string]any{"id": a.PrincipalID, "appId": a.AppID, "displayName": a.Name, "tags": []string{"WindowsAzureActiveDirectoryOnPremApp"}})
				if start == 0 {
					break
				}
			}
			response := map[string]any{"value": value}
			if start == 0 {
				next := d.graphServer.URL + p + "?$skiptoken=second"
				if d.options.BadContinuation != "" {
					next = d.options.BadContinuation
				}
				response["@odata.nextLink"] = next
			}
			jsonResponse(w, response)
			return
		}
		for _, a := range d.entries {
			if p == "/beta/applications" && r.URL.Query().Get("$filter") == "appId eq '"+a.AppID+"'" {
				jsonResponse(w, map[string]any{"value": []map[string]any{{"id": a.ID, "appId": a.AppID}}})
				return
			}
			if p == "/beta/applications/"+a.ID+"/onPremisesPublishing" {
				if d.publishReads == nil {
					d.publishReads = make(map[string]int)
				}
				d.publishReads[a.ID]++
				if !a.Owned {
					graphError(w, 403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
					return
				}
				out := map[string]any{"externalUrl": "https://" + a.Host + "/", "isOnPremPublishingEnabled": true}
				selected := a.current
				if a.hideSelection {
					selected = a.old
				}
				m := map[string]any{"thumbprint": strings.ToUpper(entra.Thumbprint(selected.Leaf)), "subjectName": selected.Leaf.Subject.String(), "expiryDate": selected.Leaf.NotAfter}
				switch a.FailShape {
				case "missing":
				case "renamed":
					out["renamedCertificateMetadata"] = m
				case "malformed":
					out["verifiedCustomDomainCertificatesMetadata"] = true
				default:
					out["verifiedCustomDomainCertificatesMetadata"] = m
				}
				jsonResponse(w, out)
				return
			}
		}
	case http.MethodPatch:
		for _, a := range d.entries {
			if p == "/beta/applications/"+a.ID && r.URL.RawQuery == "" {
				d.patch(w, r, a)
				return
			}
		}
	}
	w.WriteHeader(404)
}

func (d *Double) patch(w http.ResponseWriter, r *http.Request, a *Application) {
	d.attempts++
	if d.patchReads == nil {
		d.patchReads = make(map[string][]int)
	}
	d.patchReads[a.ID] = append(d.patchReads[a.ID], d.publishReads[a.ID])
	if !a.Owned || d.options.DenyPatch || a.ID == d.denyApplication {
		graphError(w, 403, "Authorization_RequestDenied", "The certificate properties are not writable.")
		return
	}
	if a.ID == d.failBeforeApply {
		d.failBeforeApply = ""
		graphError(w, 503, "ServiceUnavailable", "The service was not available.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	encoded, password, ok := certificateFields(body)
	if !ok {
		graphError(w, 400, "Request_BadRequest", "The custom-domain credential fields did not match the required shape.")
		return
	}
	binary, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(binary) == 0 || password == "" {
		w.WriteHeader(400)
		return
	}
	key, bundle, err := pki.DecodePFX(binary, vault.SecretString(password))
	if err != nil || bundle.Leaf.VerifyHostname(a.Host) != nil || pki.KeyMatchesCertificate(key, bundle.Leaf) != nil {
		w.WriteHeader(400)
		return
	}
	d.canaries = append(d.canaries, password, encoded)
	cert := &tls.Certificate{PrivateKey: key, Certificate: [][]byte{bundle.Leaf.Raw}, Leaf: bundle.Leaf}
	for _, c := range bundle.Chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	set := func(b *Application) {
		if !d.clk.Now().Before(b.servesAt) {
			b.old = b.current
		}
		b.current = cert
		b.servesAt = d.clk.Now().Add(d.options.Delay)
	}
	set(a)
	if d.options.Shared {
		for _, b := range d.entries {
			if b != a && cert.Leaf.VerifyHostname(b.Host) == nil {
				set(b)
			}
		}
	}
	d.uploads++
	if d.options.StaleAfterError && d.uploads == 1 || d.staleUpload == d.uploads {
		a.hideSelection = true
		graphError(w, 503, "ServiceUnavailable", "The service was not available.")
		return
	}
	if d.options.LostAnswer && d.uploads == 1 {
		if h, ok := w.(http.Hijacker); ok {
			c, _, err := h.Hijack()
			if err == nil {
				_ = c.Close()
				return
			}
		}
		w.WriteHeader(503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ContainsCanary avoids including a sensitive value in the assertion message.
func ContainsCanary(data []byte, canaries []string) bool {
	for _, s := range canaries {
		if s != "" && bytes.Contains(data, []byte(s)) {
			return true
		}
	}
	return false
}
