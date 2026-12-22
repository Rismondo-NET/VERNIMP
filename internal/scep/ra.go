package scep

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	raValidity = 365 * 24 * time.Hour
	raRenewal  = 30 * 24 * time.Hour
	// maxCredentials bounds how many keys one message is tried with.
	maxCredentials = 5
)

// The registration authority key only reads requests and signs replies. It
// never signs a certificate for a device.
func newRAKey() (*rsa.PrivateKey, error) {
	key, err := pki.GenerateCAKey(pki.RSA3072)
	if err != nil {
		return nil, err
	}
	private, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("scep: the registration authority needs an RSA key")
	}
	return private, nil
}

// prepareRA makes the key of a registration authority before the write
// transaction, because an RSA key takes long. EST has no such authority, and a
// registration certificate has its own key: nil.
func (s *Server) prepareRA(p Settings) (*rsa.PrivateKey, error) {
	if p.Protocol == ProtocolEST || p.RegistrationCertificateID != "" {
		return nil, nil
	}
	return newRAKey()
}

// installRA makes key the current registration authority. The previous one keeps
// decrypting until its certificate expires, for devices that cached it.
func (s *Server) installRA(ctx context.Context, tx *sql.Tx, actor, profile string, ca store.CAProfile, key *rsa.PrivateKey) error {
	serial, err := pki.RandomSerial()
	if err != nil {
		return err
	}
	now := s.now().UTC().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "VERNIMP SCEP RA " + profile},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(raValidity), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	var cert *x509.Certificate
	if ca.Source == store.CASourceVernimp {
		cert, err = s.ca.IssueRegistrationAuthority(ctx, tx, ca.ID, template, key.Public())
	} else {
		// A public CA issues no registration authority. Devices then trust this
		// certificate by its fingerprint.
		var der []byte
		if der, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key); err == nil {
			cert, err = x509.ParseCertificate(der)
		}
	}
	if err != nil {
		return err
	}
	if err := s.retireRA(ctx, tx, profile); err != nil {
		return err
	}
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		return err
	}
	defer secret.Zero()
	id := store.NewID("scc")
	ref, err := s.ca.Keys.Put(ctx, tx, id, purposeRA, secret)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO scep_credentials(id,profile_id,kind,secret_id,cert_der,not_after_ms,created_ms) VALUES(?,?,'ra',?,?,?,?)",
		id, profile, ref, cert.Raw, store.Ms(cert.NotAfter), store.Ms(now)); err != nil {
		return err
	}
	return s.event(ctx, tx, actor, "scep.ra_issued", profile, map[string]any{"ca_profile": ca.ID, "fingerprint": pki.Fingerprint(cert), "not_after": cert.NotAfter.UTC().Format(time.RFC3339)})
}

// retireRA leaves the current registration authority for devices that cached it.
func (s *Server) retireRA(ctx context.Context, tx *sql.Tx, profile string) error {
	_, err := tx.ExecContext(ctx, "UPDATE scep_credentials SET retired_ms=? WHERE profile_id=? AND kind='ra' AND retired_ms IS NULL", store.Ms(s.now().UTC().Truncate(time.Second)), profile)
	return err
}

// raDue says whether the profile needs a new registration authority: it has
// none, it expires soon, or the CA has moved to another issuing certificate. A
// registration certificate is renewed like any other certificate.
func (s *Server) raDue(ctx context.Context, q store.Querier, p Profile) (bool, error) {
	if p.RegistrationCertificateID != "" {
		return false, nil
	}
	var der []byte
	err := q.QueryRowContext(ctx, "SELECT cert_der FROM scep_credentials WHERE profile_id=? AND kind='ra' AND retired_ms IS NULL", p.ID).Scan(&der)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	now, end := s.now(), time.Time{}
	if p.Issuer == issuerVernimp {
		chain, err := s.ca.Chain(ctx, q, p.CAID)
		if err != nil {
			return false, err
		}
		if cert.CheckSignatureFrom(chain[0]) != nil {
			return true, nil
		}
		for _, c := range chain {
			if end.IsZero() || c.NotAfter.Before(end) {
				end = c.NotAfter
			}
		}
	}
	// A certificate that already ends with its CA cannot be extended.
	return cert.NotAfter.Sub(now) < raRenewal && (end.IsZero() || cert.NotAfter.Before(end)), nil
}

// credentials returns the current registration authority first, followed by
// retired ones whose certificate has not expired.
func (s *Server) credentials(ctx context.Context, q store.Querier, p Profile) ([]raCredential, error) {
	var out []raCredential
	if p.RegistrationCertificateID != "" {
		var err error
		if out, err = s.registrationCredentials(ctx, q, p); err != nil {
			return nil, err
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT id,secret_id,cert_der,retired_ms IS NOT NULL FROM scep_credentials
		WHERE profile_id=? AND kind='ra' AND not_after_ms>? ORDER BY retired_ms IS NOT NULL,created_ms DESC LIMIT ?`, p.ID, store.Ms(s.now()), maxCredentials)
	if err != nil {
		return nil, err
	}
	type row struct {
		id, secret string
		der        []byte
		retired    bool
	}
	var held []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.secret, &r.der, &r.retired); err != nil {
			rows.Close()
			return nil, err
		}
		held = append(held, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(out) == 0 && (len(held) == 0 || held[0].retired) {
		return nil, errMissing
	}
	for _, r := range held {
		cert, err := x509.ParseCertificate(r.der)
		if err != nil {
			return nil, err
		}
		c, err := s.openCredential(ctx, q, r.secret, r.id, purposeRA, cert)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// openCredential takes the key of cert out of the vault for one message.
func (s *Server) openCredential(ctx context.Context, q store.Querier, secretID, object, purpose string, cert *x509.Certificate) (raCredential, error) {
	secret, err := s.ca.Keys.Get(ctx, q, secretID, object, purpose)
	if err != nil {
		return raCredential{}, err
	}
	signer, err := pki.ParsePKCS8(secret)
	secret.Zero()
	if err != nil {
		return raCredential{}, err
	}
	key, ok := signer.(*rsa.PrivateKey)
	if !ok || pki.KeyMatchesCertificate(key, cert) != nil {
		return raCredential{}, errors.New("scep: the registration authority key does not match its certificate")
	}
	return raCredential{cert, key}, nil
}
