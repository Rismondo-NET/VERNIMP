package scep

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The SCEP client of Windows accepts a certificate only when the CA that signed
// it also signed the registration authority. An AD CS CA signs one like any
// other certificate, so a profile names a certificate that VERNIMP holds and
// renews. Its key stays where the certificate keeps it.

// Why a certificate cannot be the registration authority of a profile.
const (
	registrationMissing     = "missing"
	registrationArchived    = "archived"
	registrationNotIssued   = "not_issued"
	registrationNoKey       = "no_key"
	registrationKeyBroken   = "key_unusable"
	registrationRevoked     = "revoked"
	registrationExpired     = "expired"
	registrationEarly       = "not_valid_yet"
	registrationKeyType     = "key_type"
	registrationKeyUsage    = "key_usage"
	registrationCA          = "ca_certificate"
	registrationEnvironment = "environment"
	registrationIssuer      = "issuer"
)

func registrationMessage(problem string) string {
	switch problem {
	case registrationMissing:
		return "it does not exist or was deleted"
	case registrationArchived:
		return "it is archived, so VERNIMP does not renew it"
	case registrationNotIssued:
		return "it has not been issued yet"
	case registrationNoKey:
		return "VERNIMP does not hold the private key of its current version"
	case registrationKeyBroken:
		return "its stored private key cannot be read or does not belong to it. Renew it"
	case registrationRevoked:
		return "its current version is revoked. Renew it"
	case registrationExpired:
		return "it has expired. Renew it"
	case registrationEarly:
		return "it is not valid yet"
	case registrationKeyType:
		return "it has no RSA key, which SCEP needs"
	case registrationKeyUsage:
		return "its key usage has to allow digital signature and key encipherment. Use an AD CS template with the purpose Signature and encryption"
	case registrationCA:
		return "it is a CA certificate"
	case registrationEnvironment:
		return "it belongs to another environment than the CA of the profile"
	case registrationIssuer:
		return "the AD CS CA of the profile has not signed it"
	}
	return ""
}

// RegistrationCertificate is a certificate that is, or could be, the
// registration authority of a profile.
type RegistrationCertificate struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// Problem says why it cannot be used, Message the same for people.
	Problem string `json:"problem,omitempty"`
	Message string `json:"message,omitempty"`
	// OtherIssuer says that the CA signs with another certificate since.
	OtherIssuer bool `json:"otherIssuer,omitempty"`
	// Delivered says that a destination is or was set up for it, whatever became
	// of the delivery. Its key can then also be outside VERNIMP.
	Delivered bool `json:"delivered,omitempty"`
}

type registration struct {
	RegistrationCertificate
	versions []store.Version // the current one first
	leaf     *x509.Certificate
	chain    []*x509.Certificate
}

// registration reads the certificate id for a profile of the AD CS CA ca. The
// newest version counts, and no older one takes its place.
func (s *Server) registration(ctx context.Context, q store.Querier, ca store.CAProfile, id string) (registration, error) {
	r := registration{RegistrationCertificate: RegistrationCertificate{ID: id}}
	problem, err := s.readRegistration(ctx, q, ca, &r)
	if err == nil && problem == "" {
		// What the records say is not enough: devices need the key itself.
		v := r.versions[0]
		if _, keyErr := s.openCredential(ctx, q, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey, r.leaf); keyErr != nil {
			problem, err = registrationKeyBroken, ctx.Err()
		}
	}
	r.Problem, r.Message = problem, registrationMessage(problem)
	return r, err
}

func (s *Server) readRegistration(ctx context.Context, q store.Querier, ca store.CAProfile, r *registration) (string, error) {
	c, err := store.GetCertificate(ctx, q, r.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && c.Deleted) {
		return registrationMissing, nil
	}
	if err != nil {
		return "", err
	}
	r.Name = c.Name
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bindings WHERE certificate_id=?1) OR EXISTS(SELECT 1 FROM deployments WHERE certificate_id=?1)`, c.ID).Scan(&r.Delivered); err != nil {
		return "", err
	}
	if r.versions, err = store.ListVersions(ctx, q, c.ID); err != nil {
		return "", err
	}
	if len(r.versions) == 0 {
		return registrationNotIssued, nil
	}
	v := r.versions[0]
	r.ExpiresAt = &v.NotAfter
	leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil {
		return "", err
	}
	if r.leaf = leaf[0]; v.ChainPEM != "" {
		if r.chain, err = pki.ParseCertificatesPEM([]byte(v.ChainPEM)); err != nil {
			return "", err
		}
	}
	revoked, err := store.IsVersionRevoked(ctx, q, v.ID)
	if err != nil {
		return "", err
	}
	signer, err := s.latestIssuer(ctx, q, ca.ID)
	if err != nil {
		return "", err
	}
	signed := signer != nil && r.leaf.CheckSignatureFrom(signer) == nil
	r.OtherIssuer = signer != nil && !signed
	const usage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	key, _ := r.leaf.PublicKey.(*rsa.PublicKey)
	switch now := s.now(); {
	case c.Archived:
		return registrationArchived, nil
	case r.leaf.IsCA:
		return registrationCA, nil
	case key == nil || key.N.BitLen() < 2048:
		return registrationKeyType, nil
	case v.KeySecretID == "":
		return registrationNoKey, nil
	case r.leaf.KeyUsage&usage != usage:
		return registrationKeyUsage, nil
	case c.Environment != ca.Environment:
		return registrationEnvironment, nil
	case v.IssuedBy(c) != ca.ID && !signed:
		return registrationIssuer, nil
	case revoked:
		return registrationRevoked, nil
	case !now.Before(r.leaf.NotAfter):
		return registrationExpired, nil
	case now.Before(r.leaf.NotBefore):
		return registrationEarly, nil
	}
	return "", nil
}

// Only accepted versions can supply a chain to devices or identify the issuer
// of a registration certificate.
const latestIssuerChain = `SELECT versions.chain_pem FROM versions JOIN certificates c ON c.id=versions.certificate_id
	WHERE COALESCE(versions.ca_profile_id,c.ca_profile_id)=? AND versions.chain_pem<>''
	AND NOT ` + store.UnreleasedDeviceVersion + ` ORDER BY versions.created_ms DESC,versions.rowid DESC LIMIT 1`

// latestIssuer is the certificate with which the CA signed last, or nil as long
// as it has issued nothing for VERNIMP.
func (s *Server) latestIssuer(ctx context.Context, q store.Querier, ca string) (*x509.Certificate, error) {
	var chain string
	err := q.QueryRowContext(ctx, latestIssuerChain, ca).Scan(&chain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertificatesPEM([]byte(chain))
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// checkRegistration refuses a certificate that cannot be the registration
// authority of a profile of ca.
func (s *Server) checkRegistration(ctx context.Context, q store.Querier, ca store.CAProfile, id string) error {
	r, err := s.registration(ctx, q, ca, id)
	if err != nil || r.Problem == "" {
		return err
	}
	name := "the certificate"
	if r.Name != "" {
		name = "\"" + r.Name + "\""
	}
	return input(name + " cannot be the registration certificate: " + r.Message)
}

// completeRegistration adds the registration certificate to a profile that
// names one. Without a usable one the profile has no registration authority.
func (s *Server) completeRegistration(ctx context.Context, q store.Querier, p *Profile) (registration, error) {
	ca, err := store.GetCAProfile(ctx, q, p.CAID)
	if err != nil {
		return registration{}, err
	}
	// The environment of the profile is fixed, that of its CA is not.
	ca.Environment = p.Environment
	r, err := s.registration(ctx, q, ca, p.RegistrationCertificateID)
	if err != nil {
		return r, err
	}
	p.RegistrationCertificate, p.RAExpiresAt = &r.RegistrationCertificate, nil
	if r.Problem == "" {
		p.RAExpiresAt = r.ExpiresAt
	} else if p.Status == "active" {
		p.Status = "registration_needed"
	}
	return r, nil
}

// registrationCredentials returns the current version of the registration
// certificate, then earlier ones that a device may have cached.
func (s *Server) registrationCredentials(ctx context.Context, q store.Querier, p Profile) ([]raCredential, error) {
	r, err := s.completeRegistration(ctx, q, &p)
	if err != nil {
		return nil, err
	}
	if r.Problem != "" {
		return nil, errMissing
	}
	var out []raCredential
	for i, v := range r.versions {
		if len(out) == maxCredentials {
			break
		}
		if i > 0 {
			revoked, err := store.IsVersionRevoked(ctx, q, v.ID)
			if err != nil {
				return nil, err
			}
			if revoked || v.KeySecretID == "" || !s.now().Before(v.NotAfter) {
				continue
			}
		}
		leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		if err != nil {
			return nil, err
		}
		if _, ok := leaf[0].PublicKey.(*rsa.PublicKey); !ok && i > 0 {
			continue
		}
		c, err := s.openCredential(ctx, q, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey, leaf[0])
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// registrationChain is the CA that signed the registration certificate, then its
// parents and what the CA signs with now.
func (s *Server) registrationChain(ctx context.Context, p Profile) ([]*x509.Certificate, error) {
	r, err := s.completeRegistration(ctx, s.db(), &p)
	if err != nil {
		return nil, err
	}
	if r.Problem != "" {
		return nil, errMissing
	}
	known, err := s.issuerChain(ctx, p)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	all := append(r.chain, known...)
	i := slices.IndexFunc(all, func(c *x509.Certificate) bool { return r.leaf.CheckSignatureFrom(c) == nil })
	if i < 0 {
		return nil, errMissing
	}
	return unique(append([]*x509.Certificate{all[i]}, all...)), nil
}

// RegistrationCertificates lists the certificates of an AD CS CA that VERNIMP
// renews, with the reason why one cannot be a registration certificate.
func (s *Server) RegistrationCertificates(ctx context.Context, id string) ([]RegistrationCertificate, error) {
	ca, err := store.GetCAProfile(ctx, s.db(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && ca.Source != store.CASourceADCS) {
		return nil, input("choose a Microsoft AD CS CA")
	}
	if err != nil {
		return nil, err
	}
	// The key of a certificate with an external CSR is not here.
	rows, err := s.db().QueryContext(ctx, `SELECT c.id FROM certificates c JOIN ca_profiles ca ON ca.id=c.ca_profile_id AND ca.source=?
		WHERE c.archived=0 AND NOT EXISTS(SELECT 1 FROM certificate_public_csrs WHERE certificate_id=c.id)
		AND NOT EXISTS(SELECT 1 FROM certificate_local_keys WHERE certificate_id=c.id) ORDER BY c.name`, store.CASourceADCS)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	out := []RegistrationCertificate{}
	for _, id := range ids {
		r, err := s.registration(ctx, s.db(), ca, id)
		if err != nil {
			return nil, err
		}
		if !slices.Contains([]string{registrationIssuer, registrationEnvironment, registrationNotIssued}, r.Problem) {
			out = append(out, r.RegistrationCertificate)
		}
	}
	return out, nil
}
