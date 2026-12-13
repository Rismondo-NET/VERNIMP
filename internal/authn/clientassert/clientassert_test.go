package clientassert

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestTheAssertionSaysWhoSignedItForWhomAndForHowLong(t *testing.T) {
	const client, audience = "11111111-2222-4333-8444-555555555555", "https://login.example.test/token"
	made := time.Date(2031, 5, 4, 10, 30, 0, 0, time.UTC)
	certificate, key, err := NewCertificate("test", made)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCertificatesPEM([]byte(certificate))
	if err != nil {
		t.Fatal(err)
	}
	thumb := sha256.Sum256(certs[0].Raw)
	now := made.Add(48 * time.Hour)
	ids := map[string]bool{}
	for range 2 {
		assertion, err := Mint(certificate, key, client, audience, now)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.PS256})
		if err != nil {
			t.Fatalf("not a PS256 token: %v", err)
		}
		header := signed.Headers[0]
		if header.Algorithm != "PS256" || header.ExtraHeaders["x5t#S256"] != base64.RawURLEncoding.EncodeToString(thumb[:]) || header.ExtraHeaders["typ"] != "JWT" {
			t.Errorf("header: %+v", header)
		}
		var claims jwt.Claims
		if err := signed.Claims(certs[0].PublicKey, &claims); err != nil {
			t.Fatalf("signature: %v", err)
		}
		if claims.Issuer != client || claims.Subject != client || len(claims.Audience) != 1 || claims.Audience[0] != audience {
			t.Errorf("who and for whom: %+v", claims)
		}
		if !claims.IssuedAt.Time().Equal(now) || !claims.NotBefore.Time().Equal(now) || !claims.Expiry.Time().Equal(now.Add(5*time.Minute)) {
			t.Errorf("how long: iat %v nbf %v exp %v", claims.IssuedAt.Time(), claims.NotBefore.Time(), claims.Expiry.Time())
		}
		if claims.ID == "" || ids[claims.ID] {
			t.Errorf("jti %q is not new", claims.ID)
		}
		ids[claims.ID] = true
	}
	if _, err := Mint(certificate, key, client, audience, made.AddDate(1, 0, 1)); err != ErrUnusable {
		t.Errorf("after the certificate ended: %v", err)
	}
}
