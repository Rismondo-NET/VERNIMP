package acmeserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

var accountAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256}

const nonceLifetime = 10 * time.Minute
const maxUsedNonces = 65536

// vernimpd runs as one process. Its signing key and replay cache are local
// to that process and start fresh after a restart.
type nonceState struct {
	key        [32]byte
	mu         sync.Mutex
	used       map[[32]byte]int64
	pruneAfter int64
}

func fillRandom(b []byte) { _, _ = rand.Read(b) }

func randomToken() string {
	var b [32]byte
	fillRandom(b[:])
	return encoding.EncodeToString(b[:])
}

// parseJWS accepts exactly the flattened JSON serialization used by ACME.
// It rejects even an empty unprotected header and checks for duplicate fields.
func parseJWS(raw []byte, algs []jose.SignatureAlgorithm) (*jose.JSONWebSignature, error) {
	var env struct {
		Protected *string `json:"protected"`
		Payload   *string `json:"payload"`
		Signature *string `json:"signature"`
	}
	if err := strictJSON(raw, &env); err != nil || env.Protected == nil || env.Payload == nil || env.Signature == nil {
		return nil, malformed("expected a flattened JWS")
	}
	header, err := encoding.DecodeString(*env.Protected)
	if err != nil {
		return nil, malformed("invalid protected header")
	}
	var h struct {
		Algorithm string          `json:"alg"`
		Nonce     json.RawMessage `json:"nonce"`
		URL       string          `json:"url"`
		KeyID     json.RawMessage `json:"kid"`
		Key       json.RawMessage `json:"jwk"`
	}
	if err := strictJSON(header, &h); err != nil {
		return nil, malformed("invalid protected header")
	}
	for _, field := range []json.RawMessage{h.Nonce, h.KeyID} {
		var value string
		if field != nil && (json.Unmarshal(field, &value) != nil || value == "") {
			return nil, malformed("invalid protected nonce or key identifier")
		}
	}
	if h.Key != nil {
		if err := uniqueObject(h.Key); err != nil {
			return nil, malformed("invalid public JWK")
		}
	}
	for _, part := range []*string{env.Payload, env.Signature} {
		if _, err := encoding.DecodeString(*part); err != nil {
			return nil, malformed("invalid JWS encoding")
		}
	}
	j, err := jose.ParseSignedJSON(string(raw), algs)
	if err != nil || len(j.Signatures) != 1 {
		return nil, malformed("invalid JWS algorithm or signature format")
	}
	return j, nil
}

func uniqueObject(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	opening, err := d.Token()
	if err != nil || opening != json.Delim('{') {
		return errors.New("expected a JSON object")
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || seen[strings.ToLower(name)] {
			return errors.New("duplicate JSON field")
		}
		seen[strings.ToLower(name)] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return err
		}
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func strictJSON(raw []byte, dst any) error {
	if err := uniqueObject(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

func thumbprint(jwk *jose.JSONWebKey) (string, error) {
	if jwk == nil || !jwk.IsPublic() || !jwk.Valid() {
		return "", malformed("a public account key is required")
	}
	switch key := jwk.Key.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() {
			return "", problem(400, "badPublicKey", "use an ES256 account key")
		}
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E < 65537 {
			return "", problem(400, "badPublicKey", "use a 2048- to 4096-bit RSA account key")
		}
	default:
		return "", problem(400, "badPublicKey", "use an ES256 or RS256 account key")
	}
	hash, err := jwk.Thumbprint(crypto.SHA256)
	return encoding.EncodeToString(hash), err
}

func protectedURL(h jose.Header) string {
	raw, _ := h.ExtraHeaders[jose.HeaderKey("url")].(string)
	return raw
}

func (s *Server) nonceMAC(profile string, body []byte) []byte {
	mac := hmac.New(sha256.New, s.nonces.key[:])
	_, _ = mac.Write(body)
	_, _ = mac.Write([]byte(profile))
	return mac.Sum(nil)
}

func (s *Server) createNonce(_ context.Context, profile string) (string, error) {
	var raw [24 + sha256.Size]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(s.now().Add(nonceLifetime).UnixMilli()))
	fillRandom(raw[8:24])
	s.nonces.mu.Lock()
	copy(raw[24:], s.nonceMAC(profile, raw[:24]))
	s.nonces.mu.Unlock()
	return encoding.EncodeToString(raw[:]), nil
}

func (s *Server) consumeNonce(_ context.Context, profile, n string) error {
	raw, err := encoding.DecodeString(n)
	if err != nil || len(raw) != 24+sha256.Size {
		return badNonce
	}
	now := s.now().UnixMilli()
	expires := int64(binary.BigEndian.Uint64(raw[:8]))
	if expires <= now {
		return badNonce
	}
	state := &s.nonces
	state.mu.Lock()
	defer state.mu.Unlock()
	if !hmac.Equal(raw[24:], s.nonceMAC(profile, raw[:24])) {
		return badNonce
	}
	if now >= state.pruneAfter {
		for key, until := range state.used {
			if until <= now {
				delete(state.used, key)
			}
		}
		state.pruneAfter = now + time.Second.Milliseconds()
	}
	key := [32]byte(raw[24:])
	if _, used := state.used[key]; used {
		return badNonce
	}
	if len(state.used) >= maxUsedNonces {
		fillRandom(state.key[:])
		clear(state.used)
		return badNonce
	}
	state.used[key] = expires
	return nil
}
