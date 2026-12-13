package mcp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

const tokenPrefix = "vmcp_"
const tokenSize = 32

// newToken returns the credential for the one-time response and its digest for
// persistence. The digest covers the entire bearer token, including its prefix.
func newToken() (string, [32]byte) {
	var data [tokenSize]byte
	rand.Read(data[:])
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(data[:])
	return token, sha256.Sum256([]byte(token))
}

// BearerDigest recognises one MCP credential and returns only its digest.
func BearerDigest(values []string) ([32]byte, bool) {
	if len(values) != 1 {
		return [32]byte{}, false
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	token = strings.TrimLeft(token, " ")
	encoded, ok := strings.CutPrefix(token, tokenPrefix)
	if !strings.EqualFold(scheme, "Bearer") || !ok || len(encoded) != base64.RawURLEncoding.EncodedLen(tokenSize) {
		return [32]byte{}, false
	}
	var data [tokenSize]byte
	if n, err := base64.RawURLEncoding.Strict().Decode(data[:], []byte(encoded)); err != nil || n != tokenSize {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(token)), true
}
