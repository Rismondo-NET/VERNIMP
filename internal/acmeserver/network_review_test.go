package acmeserver

import (
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestACMEHTTPRedirectTrust(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	const host = "node.example.test"
	key := newKey(t, elliptic.P256())
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER(t, key, host)})
	req, err := f.server.PrepareCSR(f.ctx, "test", CSRInput{CAID: f.caID, PEM: string(csr), ValidityDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.SignCSR(f.ctx, "test", req.CertificateID); err != nil {
		t.Fatal(err)
	}
	chain, _, err := f.server.DownloadCSR(f.ctx, "test", req.CertificateID, "pem")
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	clear(keyDER)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	p := Profile{CAID: f.caID}
	n := proofNetwork{clock: f.server.ca.Clock, database: f.server.db()}
	config, err := n.redirectTLS(f.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	connect := func(cfg *tls.Config) error {
		transport := &http.Transport{TLSClientConfig: cfg}
		defer transport.CloseIdleConnections()
		resp, err := (&http.Client{Transport: transport}).Get(ts.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	config.ServerName = host
	if err := connect(config); err != nil {
		t.Fatalf("local CA and matching name: %v", err)
	}
	mismatch := config.Clone()
	mismatch.ServerName = "different.example.test"
	var nameErr x509.HostnameError
	if err := connect(mismatch); !errors.As(err, &nameErr) {
		t.Fatalf("wrong hostname: %v", err)
	}
	missing := config.Clone()
	missing.RootCAs = x509.NewCertPool()
	var untrusted x509.UnknownAuthorityError
	if err := connect(missing); !errors.As(err, &untrusted) {
		t.Fatalf("untrusted issuer: %v", err)
	}
}
