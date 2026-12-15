package monitor

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestLabUploadRequiresTheConfiguredLabRoot(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "lab-anchor.example", store.EnvLab, "")
	lab, labKey := caCert(t, now, 1, nil, nil)
	staging, stagingKey := caCert(t, now, 2, nil, nil)
	production, productionKey := caCert(t, now, 3, nil, nil)
	unknown, unknownKey := caCert(t, now, 4, nil, nil)
	s.Environments.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(lab)}
	s.Environments.IssuingCAAnchors.Staging = []string{pki.SPKIFingerprint(staging)}
	labLeaf := leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 5, csr.PublicKey, lab, labKey)
	for _, tt := range []struct {
		name  string
		chain []*x509.Certificate
	}{
		{"unknown root", []*x509.Certificate{leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 6, csr.PublicKey, unknown, unknownKey), unknown}},
		{"staging anchor", []*x509.Certificate{leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 7, csr.PublicKey, staging, stagingKey), staging}},
		{"production root", []*x509.Certificate{leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 8, csr.PublicKey, production, productionKey), production}},
		{"missing root", []*x509.Certificate{labLeaf}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(tt.chain...)), false)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "signing root") {
				t.Fatalf("upload result = %v", err)
			}
			if _, err := store.LatestVersion(ctx, s.DB.SQL(), c.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("rejected upload created a version: %v", err)
			}
		})
	}
}

func TestManualExportReclassifiesTheStoredRoot(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "reclassify.example", store.EnvLab, "")
	root, key := caCert(t, now, 1, nil, nil)
	s.Environments.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root)}
	leaf := leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 2, csr.PublicKey, root, key)
	v, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), false)
	if err != nil {
		t.Fatal(err)
	}
	s.Environments.IssuingCAAnchors.Lab = nil
	out, err := s.Export(ctx, "admin", c.ID, v.ID, ExportOptions{Format: "key"}, vault.Secret{}, func(ctx context.Context) (context.Context, error) { return ctx, nil })
	defer out.Zero()
	if !errors.Is(err, approval.ErrRequired) || len(out.Data) != 0 {
		t.Fatalf("key export after removing the lab anchor: %v", err)
	}
}

func TestProductionUploadRejectsNonproductionRootsAndInvalidServerLeaves(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "production-anchor.example", store.EnvProduction, "")
	lab, labKey := caCert(t, now, 1, nil, nil)
	staging, stagingKey := caCert(t, now, 2, nil, nil)
	root, rootKey := caCert(t, now, 3, nil, nil)
	s.Environments.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(lab)}
	s.Environments.IssuingCAAnchors.Staging = []string{pki.SPKIFingerprint(staging)}
	leaf := leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 4, csr.PublicKey, root, rootKey)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "other.example"}, DNSNames: csr.DNSNames,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	wrongCN := makeCert(t, tpl, root, csr.PublicKey, rootKey)
	tpl.Subject.CommonName = csr.DNSNames[0]
	tpl.KeyUsage = x509.KeyUsageKeyEncipherment
	wrongUsage := makeCert(t, tpl, root, csr.PublicKey, rootKey)
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	wrongEKU := makeCert(t, tpl, root, csr.PublicKey, rootKey)
	for _, tt := range []struct {
		name         string
		certificates []*x509.Certificate
		acknowledged bool
		message      string
	}{
		{"lab anchor", []*x509.Certificate{leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 6, csr.PublicKey, lab, labKey), lab},
			true, "configured lab or staging"},
		{"staging anchor", []*x509.Certificate{leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 7, csr.PublicKey, staging, stagingKey), staging},
			true, "configured lab or staging"},
		{"no acknowledgement", []*x509.Certificate{leaf, root}, false, "acknowledge"},
		{"omitted root", []*x509.Certificate{leaf}, true, "include the signing root"},
		{"different CN", []*x509.Certificate{wrongCN, root}, true, "common name"},
		{"wrong key usage", []*x509.Certificate{wrongUsage, root}, true, "key usage"},
		{"client authentication only", []*x509.Certificate{wrongEKU, root}, true, "TLS server authentication"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(tt.certificates...)), tt.acknowledged)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.message) {
				t.Fatalf("upload result = %v", err)
			}
			if _, err := store.LatestVersion(ctx, s.DB.SQL(), c.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("rejected upload created a version: %v", err)
			}
		})
	}
	v, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), true)
	want := store.ManualTrustUntrusted
	if _, available := discovery.OfflineSystemRoots(); !available {
		want = store.ManualTrustRootsUnavailable
	}
	if err != nil || v.ChainTrust != want || !v.UntrustedAcknowledged {
		t.Fatalf("acknowledged upload failed: %+v, %v", v, err)
	}
	profile, err := s.Manual(ctx, c.ID)
	if err != nil || profile.VersionTrust[v.ID] != v.ManualVersionTrust {
		t.Fatalf("version trust is absent from the certificate: %+v, %v", profile.VersionTrust, err)
	}
	var actor string
	var acknowledged bool
	err = s.DB.SQL().QueryRowContext(ctx, `SELECT actor,json_extract(detail,'$.untrusted_acknowledged')
		FROM audit_log WHERE action='version.manual_uploaded' AND object_id=?`, c.ID).Scan(&actor, &acknowledged)
	if err != nil || !acknowledged || actor != "admin" {
		t.Fatalf("audit lacks the uploader's acknowledgement: %q, %t, %v", actor, acknowledged, err)
	}
}

func TestPFXRejectsShortSuppliedPassword(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	for _, value := range []string{"short", "ééééééééééééééé"} {
		password := vault.SecretString(value)
		out, err := s.Export(t.Context(), "admin", "unknown", "unknown", ExportOptions{Format: "pfx"}, password,
			func(ctx context.Context) (context.Context, error) {
				t.Fatal("short password reached the approval path")
				return ctx, nil
			})
		password.Zero()
		if !errors.Is(err, ErrInvalid) || len(out.Data) != 0 {
			t.Fatalf("short password export result = %v", err)
		}
	}
}
