package httpapi

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestServedIssuerRequiresVisibleIdenticalLeaf(t *testing.T) {
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic"},
		NotBefore: at, NotAfter: at.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	fp, other := pki.Fingerprint(leaf), "wrong-fingerprint"
	public := string(pki.EncodeCertificatesPEM(leaf))
	sn := snapshot{versions: map[string][]store.Version{
		"visible": {{Fingerprint: other, LeafPEM: public}, {Fingerprint: fp, LeafPEM: public}},
		"broken":  {{Fingerprint: fp, LeafPEM: "invalid"}},
	}}
	rows := []endpointView{
		{ServedFingerprint: &fp, CheckedAt: stamp(at)},
		{ServedFingerprint: &other, CheckedAt: stamp(at)},
		{ServedFingerprint: &fp, CheckedAt: stamp(at), Error: "failed"},
		{ConfiguredFingerprint: &fp, CheckedAt: stamp(at)},
		{ServedFingerprint: &fp},
	}
	sn.servedIssuers("visible", rows)
	if rows[0].ServedIssuer != "CN=Synthetic" || rows[0].FingerprintMatch != nil || rows[0].ChainResult != nil {
		t.Fatal("issuer resolution must leave verification and chain trust unchanged")
	}
	for _, row := range rows[1:] {
		if row.ServedIssuer != "" {
			t.Fatal("unconfirmed observation received an issuer")
		}
	}
	for _, id := range []string{"broken", "unrelated"} {
		probe := []endpointView{{ServedFingerprint: &fp, CheckedAt: stamp(at)}}
		sn.servedIssuers(id, probe)
		if probe[0].ServedIssuer != "" {
			t.Fatal("issuer leaked across certificates")
		}
	}
}
