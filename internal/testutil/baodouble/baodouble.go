// Package baodouble is a double of the calls VERNIMP makes to OpenBao and
// HashiCorp Vault: the AppRole sign-in, one read of KV version 2 and the
// revocation of the token. It answers as the documentation of both describes, and
// every refusal has a text that must not reach anybody.
package baodouble

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// EchoedText is in every error of the double.
const EchoedText = "echoed-store-text"

// lockedAfter is how many refused sign-ins in a row lock a role, as measured with
// OpenBao 2.7.4: from then on the right secret ID is refused as well, with 403.
const lockedAfter = 5

// Server is the double. Set its members before the first call.
type Server struct {
	*httptest.Server
	mu        sync.Mutex
	RoleID    string
	SecretID  string
	Namespace string
	// Fail answers a request itself if it returns true.
	Fail    func(w http.ResponseWriter, r *http.Request) bool
	secrets map[string]version // by mount/path
	denied  map[string]bool
	tokens  map[string]bool // true: valid
	paths   []string
	wrong   int // refused sign-ins in a row
}

type version struct {
	n       int
	data    map[string]any
	deleted bool
}

// New starts a double on the loopback address.
func New(t testing.TB) *Server {
	t.Helper()
	b := &Server{RoleID: "role-1", SecretID: "invented-secret-id", secrets: map[string]version{}, denied: map[string]bool{}, tokens: map[string]bool{}}
	b.Server = httptest.NewTLSServer(http.HandlerFunc(b.serve))
	t.Cleanup(b.Close)
	return b
}

// RootsPEM is the certificate to trust.
func (b *Server) RootsPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Certificate().Raw}))
}

// Set writes a new version of the secret at place, a mount and a path.
func (b *Server) Set(place string, data map[string]any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.secrets[place] = version{n: b.secrets[place].n + 1, data: data}
}

// Version is the number of the current version.
func (b *Server) Version(place string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.secrets[place].n
}

// Delete deletes the current version.
func (b *Server) Delete(place string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v := b.secrets[place]
	v.deleted = true
	b.secrets[place] = v
}

// Deny takes or gives the right to read a place.
func (b *Server) Deny(place string, denied bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.denied[place] = denied
}

// Refuse ends the secret ID and gives a new one.
func (b *Server) Refuse(next string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.SecretID = next
}

// Unlock does what an administrator of the store or 15 minutes do.
func (b *Server) Unlock() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.wrong = 0
}

// SignIns counts the sign-ins, refused ones as well.
func (b *Server) SignIns() (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.paths {
		if p == "POST /v1/auth/approle/login" {
			n++
		}
	}
	return n
}

// Reads counts the reads of a place.
func (b *Server) Reads(place string) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	mount, path, _ := strings.Cut(place, "/")
	for _, p := range b.paths {
		if p == "GET /v1/"+mount+"/data/"+path {
			n++
		}
	}
	return n
}

// OpenTokens counts the tokens that were not revoked.
func (b *Server) OpenTokens() (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, valid := range b.tokens {
		if valid {
			n++
		}
	}
	return n
}

func refuse(w http.ResponseWriter, status int, text string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{text}})
}

func (b *Server) serve(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.paths = append(b.paths, r.Method+" "+r.URL.EscapedPath())
	if b.Fail != nil && b.Fail(w, r) {
		return
	}
	if r.Header.Get("X-Vault-Namespace") != b.Namespace {
		refuse(w, 403, EchoedText+" namespace")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == "auth/approle/login" {
		var in struct {
			RoleID   string `json:"role_id"`
			SecretID string `json:"secret_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if b.wrong >= lockedAfter && in.RoleID == b.RoleID {
			refuse(w, 403, EchoedText+" permission denied")
			return
		}
		if in.RoleID != b.RoleID || in.SecretID != b.SecretID {
			if in.RoleID == b.RoleID {
				b.wrong++
			}
			refuse(w, 400, EchoedText+" invalid "+in.SecretID)
			return
		}
		b.wrong = 0
		token := fmt.Sprintf("invented-token-%d", len(b.tokens))
		b.tokens[token] = true
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": token}})
		return
	}
	token := r.Header.Get("X-Vault-Token")
	if !b.tokens[token] {
		refuse(w, 403, EchoedText+" permission denied")
		return
	}
	if path == "auth/token/revoke-self" {
		b.tokens[token] = false
		w.WriteHeader(http.StatusNoContent)
		return
	}
	mount, rest, _ := strings.Cut(path, "/data/")
	place := mount + "/" + rest
	v, found := b.secrets[place]
	meta := map[string]any{"version": v.n, "created_time": fmt.Sprintf("2026-12-24T10:00:%02dZ", v.n), "deletion_time": "", "destroyed": false}
	switch {
	case b.denied[place]:
		refuse(w, 403, EchoedText+" permission denied")
	case !found:
		refuse(w, 404, "")
	case v.deleted:
		meta["deletion_time"] = "2026-12-24T11:00:00Z"
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": nil, "metadata": meta}})
	default:
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": v.data, "metadata": meta}})
	}
}
