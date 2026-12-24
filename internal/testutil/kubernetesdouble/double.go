// Package kubernetesdouble provides a loopback double of the parts of the
// Kubernetes API that concern TLS secrets: authentication and access reviews,
// roles, resource versions and refusals in the form of the real server. It was
// written from the public API documentation, not from a cluster.
package kubernetesdouble

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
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
	groupSuffix = `" in API group "" in the namespace "`
	secretKind  = "Secret"
	tlsType     = "kubernetes.io/tls"
)

// Faults changes how the double reacts to later requests.
type Faults struct {
	// LostRequest drops this many writes before they change anything.
	// LostAnswer drops the connection after the write.
	LostRequest, LostAnswer int
	// RateLimited refuses this many requests with 429, Failing this many
	// with 500.
	RateLimited, Failing int
	// Refusal is the message of an admission plugin that refuses writes.
	Refusal string
	// Old: a cluster without SelfSubjectReview.
	Old bool
	// NotKubernetes: something else answers at this address.
	NotKubernetes bool
	// Expired: the token is no longer accepted.
	Expired bool
	// User replaces the account the token belongs to.
	User string
}

// Rule allows verbs on secrets of a namespace, all namespaces if it is empty.
// Names limits it as resourceNames does.
type Rule struct {
	Namespace string
	Verbs     []string
	Names     []string
}

// Counts records what the double was asked to do. Writes are the accepted
// ones, Attempts all of them.
type Counts struct{ Reads, Lists, Attempts, Writes int }

// Double is the API server of one cluster.
type Double struct {
	Host  string
	Port  int
	CAPEM string // the CA that issued the server certificate
	Token string // generated for this in-process double

	t           testing.TB
	clk         clock.Clock
	mu          sync.Mutex
	ca          *x509.Certificate
	caKey       crypto.Signer
	served      *tls.Certificate
	uid         string
	rules       []Rule
	version     int
	secrets     map[string]map[string]any
	faults      Faults
	counts      Counts
	requests    []string
	sensitive   []string
	beforeWrite func()
}

// Start runs a cluster without secrets, in which the account may do nothing.
func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	d := &Double{Host: "127.0.0.1", t: t, clk: clk, uid: UUID(t), secrets: map[string]map[string]any{}, version: 1000}
	d.ca, d.caKey = Issue(t, clk, "Example cluster CA", nil, nil)
	d.CAPEM = string(pki.EncodeCertificatesPEM(d.ca))
	d.Token = d.token(time.Time{})
	d.RenewServer()
	d.Port = d.listen(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.served, nil
	}, d.handle)
	return d
}

func (d *Double) listen(cert func(*tls.ClientHelloInfo) (*tls.Certificate, error), handler http.HandlerFunc) int {
	d.t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(d.Host, "0"))
	if err != nil {
		d.t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cert}))
	}()
	d.t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// Ingress runs a TLS endpoint that serves whatever the secret holds.
func (d *Double) Ingress(namespace, name string) int {
	d.t.Helper()
	return d.listen(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert, key := d.Data(namespace, name, "tls.crt"), d.Data(namespace, name, "tls.key")
		pair, err := tls.X509KeyPair(cert, key)
		return &pair, err
	}, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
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

// Issue creates a certificate with a new key: a CA without a parent, a server
// certificate for name and the loopback address with one.
func Issue(t testing.TB, clk clock.Clock, name string, parent *x509.Certificate, signer crypto.Signer) (*x509.Certificate, crypto.Signer) {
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
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)}
	if parent == nil {
		tpl.IsCA, tpl.KeyUsage = true, x509.KeyUsageCertSign
		tpl.NotAfter = now.Add(5 * 365 * 24 * time.Hour)
		parent, signer = tpl, key
	} else {
		tpl.DNSNames, tpl.IPAddresses = []string{name}, []net.IP{net.IPv4(127, 0, 0, 1)}
		tpl.KeyUsage, tpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// RenewServer gives the API server a new certificate and key from its CA.
func (d *Double) RenewServer() {
	d.t.Helper()
	leaf, key := Issue(d.t, d.clk, "kubernetes.default.svc", d.ca, d.caKey)
	d.locked(func() {
		d.served = &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	})
}

// ReplaceCA gives the cluster a new CA and a server certificate of it, and
// returns the certificate of the new CA. CAPEM stays the old one.
func (d *Double) ReplaceCA() string {
	d.t.Helper()
	d.ca, d.caKey = Issue(d.t, d.clk, "Example cluster CA 2", nil, nil)
	d.RenewServer()
	return string(pki.EncodeCertificatesPEM(d.ca))
}

// Become makes the double answer as another cluster.
func (d *Double) Become(uid string) (was string) {
	d.locked(func() { was, d.uid = d.uid, uid })
	return was
}

func (d *Double) token(expires time.Time) string {
	d.t.Helper()
	secret := make([]byte, 48)
	if _, err := rand.Read(secret); err != nil {
		d.t.Fatal(err)
	}
	claims := map[string]any{"iss": "https://kubernetes.default.svc", "sub": "system:serviceaccount:vernimp:vernimp"}
	if !expires.IsZero() {
		claims["exp"] = expires.Unix()
	}
	body, err := json.Marshal(claims)
	if err != nil {
		d.t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(body) + "." + enc(secret)
}

// NewToken replaces the token of the account by one that expires.
func (d *Double) NewToken(expires time.Time) string {
	d.t.Helper()
	token := d.token(expires)
	d.locked(func() { d.Token = token })
	return token
}

func (d *Double) locked(f func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f()
}

// Address is host:port of the API server.
func (d *Double) Address() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

// Identity is what the adapter reads as the identity of the account.
func (d *Double) Identity() string { return "vernimp/vernimp/" + d.uid }

// Allow sets the rights of the account. Without arguments it has none.
func (d *Double) Allow(rules ...Rule) { d.locked(func() { d.rules = rules }) }

// AllowSecret gives the account the documented role for one secret.
func (d *Double) AllowSecret(namespace, name string, create bool) {
	rules := []Rule{{Namespace: namespace, Verbs: []string{"get", "update"}, Names: []string{name}}}
	if create {
		rules = append(rules, Rule{Namespace: namespace, Verbs: []string{"create"}})
	}
	d.Allow(rules...)
}

// SetFaults replaces the faults.
func (d *Double) SetFaults(f Faults) { d.locked(func() { d.faults = f }) }

// BeforeWrite runs f once, before the next write is checked.
func (d *Double) BeforeWrite(f func()) { d.locked(func() { d.beforeWrite = f }) }

// Counts returns what the double was asked to do so far.
func (d *Double) Counts() (c Counts) { d.locked(func() { c = d.counts }); return c }

// Requests lists the method and path of every request so far.
func (d *Double) Requests() (r []string) {
	d.locked(func() { r = slices.Clone(d.requests) })
	return r
}

// Sensitive returns every private key the double received or was given.
func (d *Double) Sensitive() (s []string) {
	d.locked(func() { s = slices.Clone(d.sensitive) })
	return s
}

// Put stores a secret as another client of the cluster would. change edits
// the object, which has the type kubernetes.io/tls and no data at first. An
// existing secret keeps its UID; after Delete it is another object.
func (d *Double) Put(namespace, name string, change func(object, metadata, data map[string]any)) {
	d.t.Helper()
	metadata := map[string]any{"name": name, "namespace": namespace, "uid": UUID(d.t)}
	if held, ok := d.Object(namespace, name)["metadata"].(map[string]any); ok {
		metadata["uid"] = held["uid"]
	}
	data := map[string]any{}
	object := map[string]any{"apiVersion": "v1", "kind": secretKind, "type": tlsType, "metadata": metadata, "data": data}
	if change != nil {
		change(object, metadata, data)
	}
	d.locked(func() { d.store(namespace+"/"+name, object) })
}

// PutCertificate stores a TLS secret with a new self-signed certificate and
// returns its fingerprint.
func (d *Double) PutCertificate(namespace, name string, change func(object, metadata, data map[string]any)) string {
	d.t.Helper()
	leaf, key := Issue(d.t, d.clk, "old.example.test", nil, nil)
	pem, err := pki.MarshalPKCS8(key)
	if err != nil {
		d.t.Fatal(err)
	}
	defer pem.Zero()
	d.keep(pem)
	d.Put(namespace, name, func(object, metadata, data map[string]any) {
		data["tls.crt"] = base64.StdEncoding.EncodeToString(pki.EncodeCertificatesPEM(leaf))
		data["tls.key"] = base64.StdEncoding.EncodeToString(pem.Reveal())
		if change != nil {
			change(object, metadata, data)
		}
	})
	return pki.Fingerprint(leaf)
}

func (d *Double) keep(key vault.Secret) {
	d.locked(func() { d.remember(key.Reveal()) })
}

func (d *Double) remember(pem []byte) {
	if len(pem) != 0 {
		// The second line of a PEM key is unique to it.
		d.sensitive = append(d.sensitive, strings.Split(string(pem), "\n")[1], base64.StdEncoding.EncodeToString(pem))
	}
}

// Delete removes a secret.
func (d *Double) Delete(namespace, name string) {
	d.locked(func() { delete(d.secrets, namespace+"/"+name) })
}

// Object returns a copy of a secret, nil if there is none.
func (d *Double) Object(namespace, name string) (out map[string]any) {
	d.locked(func() { out = clone(d.secrets[namespace+"/"+name]) })
	return out
}

// Data returns one decoded data key of a secret.
func (d *Double) Data(namespace, name, key string) []byte {
	data, _ := d.Object(namespace, name)["data"].(map[string]any)
	text, _ := data[key].(string)
	raw, _ := base64.StdEncoding.DecodeString(text)
	return raw
}

// Fingerprint identifies the certificate in a secret, empty if there is none.
func (d *Double) Fingerprint(namespace, name string) string {
	b, err := pki.ParseBundle(d.Data(namespace, name, "tls.crt"))
	if err != nil {
		return ""
	}
	return pki.Fingerprint(b.Leaf)
}

func clone(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

// store assigns the next resource version. The caller holds the lock.
func (d *Double) store(key string, object map[string]any) {
	d.version++
	object = clone(object)
	object["metadata"].(map[string]any)["resourceVersion"] = strconv.Itoa(d.version)
	d.secrets[key] = object
}

func (d *Double) allows(verb, namespace, name string) bool {
	return slices.ContainsFunc(d.rules, func(r Rule) bool {
		return (r.Namespace == "" || r.Namespace == namespace) && slices.Contains(r.Verbs, verb) &&
			(len(r.Names) == 0 || slices.Contains(r.Names, name))
	})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, reason, kind, name, message string) {
	reply(w, status, map[string]any{"kind": "Status", "apiVersion": "v1", "metadata": map[string]any{}, "status": "Failure",
		"message": message, "reason": reason, "details": map[string]any{"name": name, "kind": kind}, "code": status})
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = append(d.requests, r.Method+" "+r.URL.Path)
	f := &d.faults
	switch {
	case f.NotKubernetes:
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html>Sign in</html>")
		return
	case f.RateLimited > 0:
		f.RateLimited--
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusTooManyRequests, "TooManyRequests", "", "", "Too many requests, please try again later.")
		return
	case f.Failing > 0:
		f.Failing--
		refuse(w, http.StatusInternalServerError, "InternalError", "", "", "etcdserver: request timed out")
		return
	case f.Expired || r.Header.Get("Authorization") != "Bearer "+d.Token:
		refuse(w, http.StatusUnauthorized, "Unauthorized", "", "", "Unauthorized")
		return
	}
	user := f.User
	if user == "" {
		user = "system:serviceaccount:vernimp:vernimp"
	}
	switch r.URL.Path {
	case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
		if f.Old {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "404 page not found\n")
			return
		}
		reply(w, http.StatusCreated, map[string]any{"kind": "SelfSubjectReview", "apiVersion": "authentication.k8s.io/v1",
			"status": map[string]any{"userInfo": map[string]any{"username": user, "uid": d.uid, "groups": []string{"system:serviceaccounts", "system:authenticated"}}}})
		return
	case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
		var in struct {
			Spec struct {
				ResourceAttributes struct{ Namespace, Verb, Resource, Name string } `json:"resourceAttributes"`
			} `json:"spec"`
		}
		a := &in.Spec.ResourceAttributes
		ok := json.Unmarshal(body, &in) == nil && a.Resource == "secrets" && d.allows(a.Verb, a.Namespace, a.Name)
		reply(w, http.StatusCreated, map[string]any{"kind": "SelfSubjectAccessReview", "apiVersion": "authorization.k8s.io/v1",
			"status": map[string]any{"allowed": ok}})
		return
	case "/api/v1/secrets":
		d.list(w, r, user)
		return
	}
	namespace, rest, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/secrets")
	name := strings.TrimPrefix(rest, "/")
	verb := map[string]string{http.MethodGet: "get", http.MethodPut: "update", http.MethodPost: "create"}[r.Method]
	if !ok || verb == "" {
		refuse(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "", "", "the server does not allow this method on the requested resource")
		return
	}
	d.secret(w, body, verb, namespace, name, user)
}

func (d *Double) list(w http.ResponseWriter, r *http.Request, user string) {
	d.counts.Lists++
	if !slices.ContainsFunc(d.rules, func(r Rule) bool {
		return r.Namespace == "" && len(r.Names) == 0 && slices.Contains(r.Verbs, "list")
	}) {
		refuse(w, http.StatusForbidden, "Forbidden", "secrets", "", `secrets is forbidden: User "`+user+`" cannot list resource "secrets" in API group "" at the cluster scope`)
		return
	}
	q := r.URL.Query()
	if !strings.Contains(r.Header.Get("Accept"), "as=PartialObjectMetadataList") || q.Get("fieldSelector") != "type="+tlsType {
		d.t.Error("the list asked for more than the metadata of TLS secrets")
	}
	var keys []string
	for _, key := range slices.Sorted(maps.Keys(d.secrets)) {
		if d.secrets[key]["type"] == tlsType && key > q.Get("continue") {
			keys = append(keys, key)
		}
	}
	metadata := map[string]any{"resourceVersion": strconv.Itoa(d.version)}
	if limit, _ := strconv.Atoi(q.Get("limit")); limit > 0 && len(keys) > limit {
		keys = keys[:limit]
		metadata["continue"] = keys[limit-1]
	}
	items := []any{}
	for _, key := range keys {
		items = append(items, map[string]any{"metadata": d.secrets[key]["metadata"]})
	}
	reply(w, http.StatusOK, map[string]any{"kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1", "metadata": metadata, "items": items})
}

func (d *Double) secret(w http.ResponseWriter, body []byte, verb, namespace, name, user string) {
	write := verb != "get"
	if write {
		d.counts.Attempts++
		if before := d.beforeWrite; before != nil {
			d.beforeWrite = nil
			d.mu.Unlock()
			before()
			d.mu.Lock()
		}
		if d.faults.LostRequest > 0 {
			d.faults.LostRequest--
			panic(http.ErrAbortHandler)
		}
	} else {
		d.counts.Reads++
	}
	if !d.allows(verb, namespace, name) {
		refuse(w, http.StatusForbidden, "Forbidden", "secrets", name, `secrets "`+name+`" is forbidden: User "`+user+`" cannot `+verb+` resource "secrets`+groupSuffix+namespace+`"`)
		return
	}
	var in map[string]any
	if write {
		if json.Unmarshal(body, &in) != nil || in["kind"] != secretKind {
			refuse(w, http.StatusBadRequest, "BadRequest", "", "", "the object provided is unrecognized")
			return
		}
		data, _ := in["data"].(map[string]any)
		text, _ := data["tls.key"].(string)
		pem, _ := base64.StdEncoding.DecodeString(text)
		if bytes.Contains(pem, []byte("\n")) {
			d.remember(pem)
		}
		if d.faults.Refusal != "" {
			refuse(w, http.StatusForbidden, "Forbidden", "secrets", name, d.faults.Refusal)
			return
		}
	}
	if verb == "create" {
		if strings.HasPrefix(namespace, "missing") {
			refuse(w, http.StatusNotFound, "NotFound", "namespaces", namespace, `namespaces "`+namespace+`" not found`)
			return
		}
		name, _ = in["metadata"].(map[string]any)["name"].(string)
		if d.secrets[namespace+"/"+name] != nil {
			refuse(w, http.StatusConflict, "AlreadyExists", "secrets", name, `secrets "`+name+`" already exists`)
			return
		}
		in["metadata"].(map[string]any)["uid"] = UUID(d.t)
		d.accept(w, http.StatusCreated, namespace+"/"+name, in)
		return
	}
	key := namespace + "/" + name
	stored := d.secrets[key]
	switch {
	case stored == nil:
		refuse(w, http.StatusNotFound, "NotFound", "secrets", name, `secrets "`+name+`" not found`)
	case !write:
		reply(w, http.StatusOK, stored)
	case in["metadata"].(map[string]any)["resourceVersion"] != stored["metadata"].(map[string]any)["resourceVersion"]:
		refuse(w, http.StatusConflict, "Conflict", "secrets", name, `Operation cannot be fulfilled on secrets "`+name+`": the object has been modified; please apply your changes to the latest version and try again`)
	case stored["immutable"] == true || in["type"] != stored["type"]:
		refuse(w, http.StatusUnprocessableEntity, "Invalid", "Secret", name, `Secret "`+name+`" is invalid: data: Forbidden: field is immutable when `+"`immutable`"+` is set`)
	default:
		d.accept(w, http.StatusOK, key, in)
	}
}

func (d *Double) accept(w http.ResponseWriter, status int, key string, in map[string]any) {
	d.store(key, in)
	d.counts.Writes++
	if d.faults.LostAnswer > 0 {
		d.faults.LostAnswer--
		panic(http.ErrAbortHandler)
	}
	reply(w, status, d.secrets[key])
}
