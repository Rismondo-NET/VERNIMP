// Package keyvaultdouble serves a loopback Key Vault and Entra token endpoint.
package keyvaultdouble

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	Vault  = "vernimp-double"
	Host   = Vault + ".vault.azure.net"
	Tenant = "10000000-0000-4000-8000-000000000001"
	Client = "20000000-0000-4000-8000-000000000002"
	Login  = "login.microsoftonline.com"
	Secret = "synthetic-keyvault-client-secret"
	Bearer = "synthetic-keyvault-access-token"
)

type Options struct {
	LoseAnswer          bool
	StaleReads          int
	FailReadAfterImport bool
	NeverVisible        bool
	Throttled           bool
	DenyAuth            bool
}

type version struct {
	id            int
	leaf          *x509.Certificate
	tls           tls.Certificate
	compatiblePFX bool
}

type Double struct {
	Origins                    map[string]string
	Roots                      *x509.CertPool
	clock                      clock.Clock
	mu                         sync.Mutex
	options                    Options
	assertionCert              *x509.Certificate
	versions                   map[string][]version
	stale                      int
	failRead                   bool
	imports, attempts, signIns int
}

func Start(t *testing.T, clk clock.Clock, options Options) *Double {
	t.Helper()
	d := &Double{clock: clk, options: options, versions: make(map[string][]version), Roots: x509.NewCertPool()}
	vault := httptest.NewTLSServer(http.HandlerFunc(d.vault))
	login := httptest.NewTLSServer(http.HandlerFunc(d.login))
	t.Cleanup(vault.Close)
	t.Cleanup(login.Close)
	d.Roots.AddCert(vault.Certificate())
	d.Roots.AddCert(login.Certificate())
	d.Origins = map[string]string{Host: vault.URL, Login: login.URL}
	return d
}

func (d *Double) Register(cert *x509.Certificate) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.assertionCert = cert
}

func (d *Double) Configure(options Options) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.options = options
}

func (d *Double) Counts() (attempts, imports, signIns int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.attempts, d.imports, d.signIns
}

func (d *Double) Latest(name string) *x509.Certificate {
	d.mu.Lock()
	defer d.mu.Unlock()
	items := d.versions[name]
	if len(items) == 0 {
		return nil
	}
	return items[len(items)-1].leaf
}

func (d *Double) UsesCompatiblePFX(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	items := d.versions[name]
	return len(items) != 0 && items[len(items)-1].compatiblePFX
}

// Listener serves the selected bundle with its generated test key over TLS.
func (d *Double) Listener(t *testing.T, name string) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		items := d.versions[name]
		if len(items) == 0 {
			return nil, fmt.Errorf("no certificate has been imported")
		}
		selected := items[len(items)-1].tls
		return &selected, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func (d *Double) login(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.signIns++
	path := "/" + Tenant + "/oauth2/v2.0/token"
	ok := r.Method == http.MethodPost && r.URL.Path == path && r.ParseForm() == nil &&
		r.Form.Get("scope") == "https://vault.azure.net/.default" && r.Form.Get("client_id") == Client &&
		r.Form.Get("grant_type") == "client_credentials"
	if d.options.DenyAuth || !ok || (r.Form.Get("client_secret") != Secret && !d.validAssertion(r, path)) {
		send(w, 400, map[string]string{"error": "invalid_client", "error_description": "refused " + Secret})
		return
	}
	send(w, 200, map[string]any{"token_type": "Bearer", "access_token": Bearer, "expires_in": 3600})
}

func (d *Double) validAssertion(r *http.Request, path string) bool {
	if d.assertionCert == nil || r.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return false
	}
	token, err := jwt.ParseSigned(r.Form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		return false
	}
	var claims jwt.Claims
	return token.Claims(d.assertionCert.PublicKey, &claims) == nil &&
		claims.Validate(jwt.Expected{Issuer: Client, Subject: Client, AnyAudience: jwt.Audience{"https://" + Login + path}, Time: d.clock.Now()}) == nil
}

func (d *Double) vault(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+Bearer || r.URL.Query().Get("api-version") != "2025-07-01" {
		send(w, 401, failure("Unauthorized", "refused "+Bearer))
		return
	}
	if r.URL.Path == "/certificates" && r.Method == http.MethodGet {
		list := make([]map[string]any, 0)
		for name, items := range d.versions {
			latest := items[len(items)-1]
			item := document(name, latest)
			item["id"] = "https://" + Host + "/certificates/" + name
			delete(item, "cer")
			list = append(list, item)
		}
		send(w, 200, map[string]any{"value": list, "nextLink": nil})
		return
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 3 || len(parts) > 4 || parts[1] != "certificates" || parts[2] == "" {
		send(w, 400, failure("InvalidPath", "unexpected operation"))
		return
	}
	name := parts[2]
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		if d.failRead {
			d.failRead = false
			send(w, http.StatusInternalServerError, failure("InternalError", "temporary read failure"))
			return
		}
		items := d.versions[name]
		n := len(items)
		if d.imports != 0 && (d.options.NeverVisible || d.stale > 0) {
			n--
			if d.stale > 0 {
				d.stale--
			}
		}
		if n <= 0 {
			send(w, 404, failure("CertificateNotFound", "certificate not found"))
			return
		}
		send(w, 200, document(name, items[n-1]))
	case len(parts) == 4 && parts[3] == "import" && r.Method == http.MethodPost:
		d.importsCertificate(w, r, name)
	default:
		send(w, 400, failure("InvalidPath", "unexpected operation"))
	}
}

func (d *Double) importsCertificate(w http.ResponseWriter, r *http.Request, name string) {
	d.attempts++
	if d.options.Throttled {
		w.Header().Set("Retry-After", "1")
		send(w, 429, failure("Throttled", "refused "+Bearer))
		return
	}
	var in struct {
		Value    []byte `json:"value"`
		Password string `json:"pwd"`
		Policy   struct {
			Secret struct {
				Content string `json:"contentType"`
			} `json:"secret_props"`
		} `json:"policy"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || in.Policy.Secret.Content != "application/x-pkcs12" || in.Password == "" {
		send(w, 400, failure("BadParameter", "unexpected import body"))
		return
	}
	key, bundle, err := pki.DecodePFX(in.Value, vault.SecretString(in.Password))
	if err != nil {
		send(w, 400, failure("BadParameter", "certificate and key did not match"))
		return
	}
	d.imports++
	presented := tls.Certificate{Certificate: [][]byte{bundle.Leaf.Raw}, PrivateKey: key, Leaf: bundle.Leaf}
	for _, c := range bundle.Chain {
		presented.Certificate = append(presented.Certificate, c.Raw)
	}
	tripleDES, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3})
	v := version{id: d.imports, leaf: bundle.Leaf, tls: presented, compatiblePFX: bytes.Contains(in.Value, tripleDES)}
	d.versions[name] = append(d.versions[name], v)
	d.stale = d.options.StaleReads
	d.failRead = d.options.FailReadAfterImport
	if d.options.LoseAnswer {
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		send(w, 500, failure("InternalError", "response lost"))
		return
	}
	send(w, 200, document(name, v))
}

func document(name string, v version) map[string]any {
	sum := sha1.Sum(v.leaf.Raw)
	return map[string]any{
		"id":  fmt.Sprintf("https://%s/certificates/%s/%032x", Host, name, v.id),
		"x5t": base64.RawURLEncoding.EncodeToString(sum[:]), "cer": v.leaf.Raw,
		"attributes": map[string]any{"enabled": true, "exp": v.leaf.NotAfter.Unix()},
	}
}

func failure(code, message string) map[string]any {
	return map[string]any{"error": map[string]string{"code": code, "message": message}}
}

func send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
