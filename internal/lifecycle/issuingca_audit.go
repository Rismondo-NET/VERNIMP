package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Service) recordIssuingActivation(ctx context.Context, tx *sql.Tx, actor, id string, detail map[string]any) error {
	g, err := store.ActiveIssuingCAGeneration(ctx, tx, id)
	if err != nil {
		return err
	}
	profile, err := store.GetCAProfile(ctx, tx, id)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(g.CertDER)
	if err != nil {
		return err
	}
	root := cert
	if g.ChainPEM != "" {
		parents, err := pki.ParseCertificatesPEM([]byte(g.ChainPEM))
		if err != nil {
			return err
		}
		root = parents[len(parents)-1]
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["generation"] = g.Generation
	detail["fingerprint"] = pki.Fingerprint(cert)
	detail["root_spki_sha256"] = pki.SPKIFingerprint(root)
	detail["environment"] = profile.Environment
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "issuing_ca.activated", ObjectType: "ca_profile", ObjectID: id, Detail: detail})
}
