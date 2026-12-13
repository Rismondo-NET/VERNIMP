// Package entradouble is a loopback-only stand-in for the directory's sign-in:
// the authorization page, the token endpoint with certificate client assertions
// and PKCE, and the signing keys. It signs real tokens with keys made for the
// run, and it can be told to get each thing wrong.
package entradouble

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// The identifiers of the double.
const (
	Tenant = "11111111-2222-4333-8444-555555555555"
	Client = "66666666-7777-4888-8999-aaaaaaaaaaaa"
)

// Account is a person of the directory.
type Account struct {
	ObjectID, Name string
	Roles          []string
}

// The accounts of every double.
var (
	Admin    = Account{ObjectID: "a0000000-0000-4000-8000-000000000001", Name: "Ada Admin", Roles: []string{entraid.RoleAdmin}}
	Operator = Account{ObjectID: "a0000000-0000-4000-8000-000000000002", Name: "Otto Operator", Roles: []string{entraid.RoleOperator}}
	Viewer   = Account{ObjectID: "a0000000-0000-4000-8000-000000000003", Name: "Vera Viewer", Roles: []string{entraid.RoleViewer}}
	NoRole   = Account{ObjectID: "a0000000-0000-4000-8000-000000000004", Name: "Nora Nobody"}
)

// Faults is what the double gets wrong. The zero value gets nothing wrong.
type Faults struct {
	// Claims changes the claims of the next ID tokens.
	Claims func(map[string]any)
	// Algorithm signs with "none", "HS256" or "PS256" instead of RS256.
	Algorithm string
	// WrongKey signs with a key that is not published, under the published id.
	WrongKey bool
	// KeyID names another signing key in the token header.
	KeyID string
	// KeysStatus answers the key request with this status.
	KeysStatus int
	// Keys replaces the key document.
	Keys string
	// SigningKey signs the tokens and is the one published, in place of the
	// double's own.
	SigningKey *rsa.PrivateKey
	// HoldKeys is called before the key request is answered and delays it until
	// it returns. Other requests are served meanwhile.
	HoldKeys func()
	// TokenStatus, TokenError and TokenDescription refuse the token request.
	TokenStatus                  int
	TokenError, TokenDescription string
	// Down drops every connection.
	Down bool
}

type grant struct {
	account                            Account
	redirectURI, challenge, nonce, tid string
	authTime                           time.Time
	used                               bool
}

// Double is the running stand-in.
type Double struct {
	mu        sync.Mutex
	clk       clock.Clock
	server    *httptest.Server
	key       *rsa.PrivateKey
	other     *rsa.PrivateKey
	kid       string
	rotations int
	faults    Faults
	certs     map[string]*x509.Certificate // by x5t#S256
	redirects map[string]bool
	grants    map[string]*grant
	assertion map[string]bool // jti seen
	secrets   []string
	keyReads  int
	redeemed  int
	local     bool
}

// Options change how the double is served.
type Options struct {
	// Certificate serves with this pair, which has to cover localhost and
	// 127.0.0.1, so that a browser is sent to another origin than the console.
	Certificate *tls.Certificate
}

// Start runs a double on loopback until the test ends.
func Start(t testing.TB, clk clock.Clock, o Options) *Double {
	t.Helper()
	d := &Double{clk: clk, certs: map[string]*x509.Certificate{}, redirects: map[string]bool{}, grants: map[string]*grant{}, assertion: map[string]bool{}}
	var err error
	if d.other, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if err := d.rotate(); err != nil {
		t.Fatal(err)
	}
	d.server = httptest.NewUnstartedServer(http.HandlerFunc(d.serve))
	d.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	d.server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now}
	if o.Certificate != nil {
		d.server.TLS.Certificates = []tls.Certificate{*o.Certificate}
		d.local = true
	}
	d.server.StartTLS()
	t.Cleanup(d.server.Close)
	return d
}

// Network is how a server under test is pointed at the double.
func (d *Double) Network() *entraid.TestNetwork {
	n := &entraid.TestNetwork{Origin: d.server.URL, Roots: x509.NewCertPool()}
	n.Roots.AddCert(d.server.Certificate())
	if d.local {
		_, port, _ := net.SplitHostPort(d.server.Listener.Addr().String())
		n.BrowserOrigin = "https://localhost:" + port
	}
	return n
}

// Set replaces the faults.
func (d *Double) Set(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

// Rotate publishes a new signing key in place of the old one.
func (d *Double) Rotate() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rotate()
}

func (d *Double) rotate() error {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	d.rotations++
	d.key, d.kid = k, fmt.Sprintf("signing-%d", d.rotations)
	return nil
}

// RegisterCertificate is the administrator adding a certificate to the app
// registration.
func (d *Double) RegisterCertificate(certificate []byte) error {
	if block, _ := pem.Decode(certificate); block != nil {
		certificate = block.Bytes
	}
	c, err := x509.ParseCertificate(certificate)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.certs[thumbprint(c.Raw)] = c
	return nil
}

// RegisterRedirect is the administrator adding a redirect URI.
func (d *Double) RegisterRedirect(uri string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.redirects[uri] = true
}

// Secrets are every code, assertion and token that passed through, for tests
// that look for them where they must not be.
func (d *Double) Secrets() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.secrets...)
}

// Counts are how often the keys were read and a code was redeemed.
func (d *Double) Counts() (keys, tokens int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.keyReads, d.redeemed
}

func thumbprint(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func random() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// check reads an authorization request the way the directory would.
func (d *Double) check(q url.Values) error {
	switch {
	case q.Get("client_id") != Client:
		return errors.New("unknown client_id")
	case q.Get("response_type") != "code":
		return errors.New("response_type is not code")
	case q.Get("response_mode") != "form_post":
		return errors.New("response_mode is not form_post")
	case !d.redirects[q.Get("redirect_uri")]:
		return errors.New("redirect_uri is not registered")
	case q.Get("scope") != "openid profile":
		return errors.New("scope is not exactly openid profile")
	case q.Get("state") == "" || q.Get("nonce") == "":
		return errors.New("state or nonce is missing")
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		return errors.New("PKCE S256 is missing")
	}
	return nil
}

// issue makes a code for one account. The caller holds d.mu.
func (d *Double) issue(q url.Values, a Account) string {
	// A person with a session at the directory signed in some time ago; only
	// prompt=login makes them do it again.
	authTime := d.clk.Now().Add(-time.Hour)
	if q.Get("prompt") == "login" {
		authTime = d.clk.Now()
	}
	code := random()
	d.grants[code] = &grant{account: a, redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), tid: Tenant, authTime: authTime}
	d.secrets = append(d.secrets, code)
	return code
}

// Authorize is a person signing in as a at the address the server sent them
// to: the fields the directory has the browser post back.
func (d *Double) Authorize(address string, a Account) (url.Values, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	if u.Path != "/"+Tenant+"/oauth2/v2.0/authorize" {
		return nil, fmt.Errorf("not the authorization endpoint: %s", u.Path)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.faults.Down {
		return nil, errors.New("the directory is down")
	}
	q := u.Query()
	if err := d.check(q); err != nil {
		return nil, err
	}
	return url.Values{"code": {d.issue(q, a)}, "state": {q.Get("state")}, "session_state": {random()}}, nil
}

var page = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Test directory</title>
<body style="font:16px system-ui;max-width:26rem;margin:4rem auto;padding:0 1rem">
<h1>Test directory</h1>
<p>A stand-in for the sign-in page, for development. {{if .Again}}You are asked to sign in again.{{end}}</p>
{{range .Choices}}<form method="post" action="{{$.Redirect}}">
<input type="hidden" name="code" value="{{.Code}}"><input type="hidden" name="state" value="{{$.State}}">
<p><button style="width:100%;padding:.7rem">{{.Name}}</button></p></form>
{{end}}<form method="post" action="{{.Redirect}}">
<input type="hidden" name="error" value="access_denied"><input type="hidden" name="state" value="{{.State}}">
<p><button style="width:100%;padding:.7rem">Cancel</button></p></form>
</body></html>`))

func (d *Double) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if hold := d.faults.HoldKeys; hold != nil && r.URL.Path == "/"+Tenant+"/discovery/v2.0/keys" {
		d.mu.Unlock()
		hold()
		d.mu.Lock()
	}
	if d.faults.Down {
		panic(http.ErrAbortHandler)
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/"+Tenant+"/oauth2/v2.0/authorize":
		d.authorizePage(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/"+Tenant+"/oauth2/v2.0/token":
		d.token(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/"+Tenant+"/discovery/v2.0/keys":
		d.keysDocument(w)
	default:
		http.NotFound(w, r)
	}
}

func (d *Double) authorizePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if err := d.check(q); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	type choice struct{ Name, Code string }
	data := struct {
		Redirect, State string
		Again           bool
		Choices         []choice
	}{Redirect: q.Get("redirect_uri"), State: q.Get("state"), Again: q.Get("prompt") == "login"}
	for _, a := range []Account{Admin, Operator, Viewer, NoRole} {
		data.Choices = append(data.Choices, choice{a.Name, d.issue(q, a)})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = page.Execute(w, data)
}

func (d *Double) keysDocument(w http.ResponseWriter) {
	d.keyReads++
	if d.faults.KeysStatus != 0 {
		w.WriteHeader(d.faults.KeysStatus)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if d.faults.Keys != "" {
		_, _ = io.WriteString(w, d.faults.Keys)
		return
	}
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &d.signingKey().PublicKey, KeyID: d.kid, Use: "sig"}}})
}

func (d *Double) signingKey() *rsa.PrivateKey {
	if d.faults.SigningKey != nil {
		return d.faults.SigningKey
	}
	return d.key
}

func refuse(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
}

// client checks the certificate assertion of a token request.
func (d *Double) client(r *http.Request) error {
	raw := r.PostForm.Get("client_assertion")
	if r.PostForm.Get("client_assertion_type") != clientassert.Type || raw == "" || r.PostForm.Get("client_secret") != "" {
		return errors.New("a certificate client assertion and no secret is required")
	}
	d.secrets = append(d.secrets, raw)
	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil || len(signed.Signatures) != 1 {
		return errors.New("the assertion is not a PS256 JWS")
	}
	head, err := base64.RawURLEncoding.DecodeString(strings.SplitN(raw, ".", 2)[0])
	if err != nil {
		return err
	}
	var header struct {
		Thumbprint string `json:"x5t#S256"`
	}
	if err := json.Unmarshal(head, &header); err != nil {
		return err
	}
	certificate := d.certs[header.Thumbprint]
	if certificate == nil || d.clk.Now().After(certificate.NotAfter) {
		return errors.New("AADSTS700027: the certificate is not registered")
	}
	payload, err := signed.Verify(certificate.PublicKey)
	if err != nil {
		return errors.New("AADSTS700027: the assertion signature is wrong")
	}
	var claims struct {
		Issuer, Subject, Audience, ID string
		Expires                       int64
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return err
	}
	claims.Issuer, _ = m["iss"].(string)
	claims.Subject, _ = m["sub"].(string)
	claims.Audience, _ = m["aud"].(string)
	claims.ID, _ = m["jti"].(string)
	expires, _ := m["exp"].(float64)
	claims.Expires = int64(expires)
	if claims.Issuer != Client || claims.Subject != Client || claims.Audience != "https://"+r.Host+r.URL.Path ||
		claims.ID == "" || d.assertion[claims.ID] || claims.Expires <= d.clk.Now().Unix() {
		return errors.New("the claims of the assertion are not accepted")
	}
	d.assertion[claims.ID] = true
	return nil
}

func (d *Double) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		refuse(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	d.redeemed++
	if d.faults.TokenStatus != 0 {
		refuse(w, d.faults.TokenStatus, d.faults.TokenError, d.faults.TokenDescription)
		return
	}
	if r.PostForm.Get("client_id") != Client || r.PostForm.Get("grant_type") != "authorization_code" {
		refuse(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err := d.client(r); err != nil {
		refuse(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}
	g := d.grants[r.PostForm.Get("code")]
	verifier := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if g == nil || g.used || r.PostForm.Get("redirect_uri") != g.redirectURI || base64.RawURLEncoding.EncodeToString(verifier[:]) != g.challenge {
		refuse(w, http.StatusBadRequest, "invalid_grant", "AADSTS70008: the code is not accepted")
		return
	}
	g.used = true
	token, err := d.idToken(g)
	if err != nil {
		refuse(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	d.secrets = append(d.secrets, token)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3599, "scope": "openid profile", "access_token": random(), "id_token": token})
}

func (d *Double) idToken(g *grant) (string, error) {
	now := d.clk.Now()
	claims := map[string]any{
		"iss": entraid.Issuer(Tenant), "aud": Client, "tid": g.tid, "oid": g.account.ObjectID, "sub": "pairwise-" + g.account.ObjectID,
		"name": g.account.Name, "preferred_username": "someone@example.test", "nonce": g.nonce, "ver": "2.0",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "auth_time": g.authTime.Unix(),
	}
	if len(g.account.Roles) > 0 {
		claims["roles"] = g.account.Roles
	}
	if d.faults.Claims != nil {
		d.faults.Claims(claims)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	kid := d.kid
	if d.faults.KeyID != "" {
		kid = d.faults.KeyID
	}
	key := d.signingKey()
	if d.faults.WrongKey {
		key = d.other
	}
	b64 := base64.RawURLEncoding.EncodeToString
	switch d.faults.Algorithm {
	case "none":
		return b64([]byte(`{"alg":"none","kid":"`+kid+`"}`)) + "." + b64(payload) + ".", nil
	case "HS256":
		// The confusion of a public key with a shared secret.
		signing := b64([]byte(`{"alg":"HS256","kid":"`+kid+`"}`)) + "." + b64(payload)
		m := hmac.New(sha256.New, x509.MarshalPKCS1PublicKey(&d.key.PublicKey))
		m.Write([]byte(signing))
		return signing + "." + b64(m.Sum(nil)), nil
	}
	algorithm := jose.RS256
	if d.faults.Algorithm != "" {
		algorithm = jose.SignatureAlgorithm(d.faults.Algorithm)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", kid))
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}
