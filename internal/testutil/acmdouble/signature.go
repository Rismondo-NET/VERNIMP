package acmdouble

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type credential struct{ id, key, session string }

// validSignature verifies the exact bytes and stable headers expected by
// the double. It intentionally does not import the product signer.
func validSignature(r *http.Request, payload []byte, service string, now time.Time, c credential) bool {
	if r.Method != "POST" || r.URL.RequestURI() != "/" || r.Host != service+"."+Region+".amazonaws.com" ||
		r.Header.Get("X-Amz-Security-Token") != c.session {
		return false
	}
	stamp := now.UTC().Format("20060102T150405Z")
	if r.Header.Get("X-Amz-Date") != stamp {
		return false
	}
	names := []string{"content-type", "host", "x-amz-date"}
	if c.session != "" {
		names = append(names, "x-amz-security-token")
	}
	if service == "acm" || service == "secretsmanager" {
		names = append(names, "x-amz-target")
	}
	var headers strings.Builder
	for _, name := range names {
		value := r.Header.Get(name)
		if name == "host" {
			value = r.Host
		}
		if value == "" {
			return false
		}
		fmt.Fprintf(&headers, "%s:%s\n", name, value)
	}
	signed := strings.Join(names, ";")
	canonical := fmt.Sprintf("POST\n/\n\n%s\n%s\n%x", headers.String(), signed, sha256.Sum256(payload))
	scope := stamp[:8] + "/" + Region + "/" + service + "/aws4_request"
	toSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", stamp, scope, sha256.Sum256([]byte(canonical)))
	key := []byte("AWS4" + c.key)
	for _, value := range []string{stamp[:8], Region, service, "aws4_request", toSign} {
		h := hmac.New(sha256.New, key)
		_, _ = h.Write([]byte(value))
		key = h.Sum(nil)
	}
	expected := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", c.id, scope, signed, key)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(r.Header.Get("Authorization"))) == 1
}
