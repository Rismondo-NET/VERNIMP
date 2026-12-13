package graphdouble

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestGraphDoubleRejectsBareCertificateCredentials(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	d := &Double{clk: clk}
	a := &Application{ID: testID(15), Host: "proxy.example.test", Owned: true}
	c := makeLeaf(t, clk, a.Host, 1)
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	password := base64.RawURLEncoding.EncodeToString(nonce[:])
	pfx, err := pki.EncodePFX(c.PrivateKey.(crypto.Signer), pki.Bundle{Leaf: c.Leaf}, vault.SecretString(password))
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(pfx)
	for _, test := range []struct {
		key, pass any
		want      int
	}{
		{encoded, password, 400},
		{map[string]string{"type": "X509CertAndPassword", "value": encoded, "usage": "wrong"}, map[string]string{"value": password}, 400},
		{map[string]string{"type": "X509CertAndPassword", "value": encoded}, map[string]string{"value": password}, 204},
	} {
		body, err := json.Marshal(map[string]any{"onPremisesPublishing": map[string]any{"verifiedCustomDomainKeyCredential": test.key, "verifiedCustomDomainPasswordCredential": test.pass}})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPatch, "/", bytes.NewReader(body))
		d.patch(w, r, a)
		if w.Code != test.want {
			t.Fatalf("PATCH status %d; want %d", w.Code, test.want)
		}
	}
}
