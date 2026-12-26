package monitor

import (
	"context"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type ManualInput struct {
	Name            string        `json:"name"`
	Names           []string      `json:"names"`
	KeyPolicy       pki.KeyPolicy `json:"keyPolicy"`
	Subject         Subject       `json:"subject"`
	Environment     string        `json:"environment"`
	RenewBeforeDays int           `json:"renewBeforeDays"`
	EndpointID      string        `json:"endpointId"`
}

type Subject struct {
	CommonName         string `json:"commonName"`
	Organization       string `json:"organization"`
	OrganizationalUnit string `json:"organizationalUnit"`
	Country            string `json:"country"`
	Province           string `json:"province"`
	Locality           string `json:"locality"`
}

func subjectValues(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

func (s Subject) name() pkix.Name {
	return pkix.Name{CommonName: s.CommonName, Organization: subjectValues(s.Organization),
		OrganizationalUnit: subjectValues(s.OrganizationalUnit), Country: subjectValues(s.Country),
		Province: subjectValues(s.Province), Locality: subjectValues(s.Locality)}
}

func (s *Subject) validate(names []string) error {
	for _, field := range []*string{&s.CommonName, &s.Organization, &s.OrganizationalUnit, &s.Country, &s.Province, &s.Locality} {
		*field = strings.TrimSpace(*field)
		if len(*field) > 128 || strings.ContainsFunc(*field, unicode.IsControl) {
			return invalid("subject fields must be at most 128 bytes and contain no control characters")
		}
	}
	s.Country = strings.ToUpper(s.Country)
	if s.Country != "" && (len(s.Country) != 2 || s.Country[0] < 'A' || s.Country[0] > 'Z' || s.Country[1] < 'A' || s.Country[1] > 'Z') {
		return invalid("country must be a two-letter code")
	}
	if s.CommonName != "" && !slices.Contains(names, s.CommonName) {
		return invalid("the common name must be one of the requested names")
	}
	return nil
}

type Request struct {
	ID            string    `json:"id"`
	CertificateID string    `json:"certificateId"`
	CreatedAt     time.Time `json:"createdAt"`
	VersionID     string    `json:"versionId,omitempty"`
	Stale         bool      `json:"stale"`
}

type ManualCertificate struct {
	ID                  string                              `json:"id"`
	Name                string                              `json:"name"`
	Names               []string                            `json:"names"`
	KeyPolicy           string                              `json:"keyPolicy"`
	Environment         string                              `json:"environment"`
	RenewBeforeDays     int                                 `json:"renewBeforeDays"`
	Subject             Subject                             `json:"subject"`
	Paused              bool                                `json:"paused"`
	Pending             *Request                            `json:"pending,omitempty"`
	VersionTrust        map[string]store.ManualVersionTrust `json:"versionTrust,omitempty"`
	RenewalCSRCancelled bool                                `json:"renewalCSRCancelled"`
}

func normalizeNames(names []string) ([]string, error) {
	if len(names) == 0 || len(names) > 100 {
		return nil, invalid("request between 1 and 100 DNS names or IP addresses")
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		base, wildcard := strings.CutPrefix(name, "*.")
		value, ok := discovery.ProbeHost(base)
		if !ok || (wildcard && (!strings.Contains(value, ".") || strings.Contains(value, ":") || ipName(value))) {
			return nil, invalid("enter valid DNS names, leftmost wildcards or IP addresses")
		}
		if wildcard {
			value = "*." + value
		}
		out = append(out, value)
	}
	sorted := slices.Clone(out)
	slices.Sort(sorted)
	if len(slices.Compact(sorted)) != len(out) {
		return nil, invalid("requested names must be distinct")
	}
	return out, nil
}

func prepareCSR(policy pki.KeyPolicy, names []string, subject Subject) ([]byte, vault.Secret, error) {
	key, err := pki.GenerateKey(policy)
	if err != nil {
		return nil, vault.Secret{}, err
	}
	csr, err := pki.NewManualCSR(key, names, subject.name())
	if err != nil {
		return nil, vault.Secret{}, err
	}
	pemKey, err := pki.MarshalPKCS8(key)
	return csr, pemKey, err
}

func (s *Service) CreateManual(ctx context.Context, actor string, in ManualInput) (ManualCertificate, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 80 || strings.ContainsFunc(in.Name, unicode.IsControl) {
		return ManualCertificate{}, invalid("enter a certificate name of at most 80 bytes")
	}
	names, err := normalizeNames(in.Names)
	if err != nil {
		return ManualCertificate{}, err
	}
	if !slices.Contains(pki.LeafKeyPolicies(), in.KeyPolicy) {
		return ManualCertificate{}, invalid("choose RSA 3072, RSA 4096, ECDSA P-256 or ECDSA P-384")
	}
	if err := in.Subject.validate(names); err != nil {
		return ManualCertificate{}, err
	}
	if in.Environment == "" {
		in.Environment = store.EnvStaging
	}
	if !slices.Contains([]string{store.EnvLab, store.EnvStaging, store.EnvProduction}, in.Environment) {
		return ManualCertificate{}, invalid("choose lab, staging or production")
	}
	if in.RenewBeforeDays == 0 {
		in.RenewBeforeDays = 30
	}
	if in.RenewBeforeDays < 1 || in.RenewBeforeDays > 365 {
		return ManualCertificate{}, invalid("the reminder must be 1 to 365 days before expiry")
	}
	csr, key, err := prepareCSR(in.KeyPolicy, names, in.Subject)
	if err != nil {
		return ManualCertificate{}, err
	}
	defer key.Zero()
	c := store.Certificate{ID: store.NewID("cert"), Name: in.Name, Names: names, KeyPolicy: string(in.KeyPolicy),
		Environment: in.Environment, CAProfileID: "manual-csr-" + in.Environment, RenewBeforeDays: in.RenewBeforeDays, Created: s.Clock.Now()}
	var pending Request
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,source,created_ms)
 VALUES(?,?,'',?,'manual',?) ON CONFLICT(id) DO NOTHING`, c.CAProfileID, "Manual CSR ("+c.Environment+")", c.Environment, store.Ms(c.Created)); err != nil {
			return err
		}
		if err := store.CreateCertificate(ctx, tx, c); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES(?,?)`, c.ID, store.JSONString(in.Subject)); err != nil {
			return err
		}
		if in.EndpointID != "" {
			result, err := tx.ExecContext(ctx, `UPDATE monitored_endpoints SET certificate_id=?,next_probe_ms=? WHERE id=? AND certificate_id IS NULL`,
				c.ID, store.Ms(s.Clock.Now()), in.EndpointID)
			if err != nil {
				return err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrConflict
			}
		}
		var err error
		pending, err = s.saveCSR(ctx, tx, actor, c.ID, csr, key)
		return err
	})
	return manualView(c, in.Subject, &pending), err
}

func manualView(c store.Certificate, subject Subject, pending *Request) ManualCertificate {
	return ManualCertificate{ID: c.ID, Name: c.Name, Names: c.Names, KeyPolicy: c.KeyPolicy, Environment: c.Environment,
		RenewBeforeDays: c.RenewBeforeDays, Paused: c.Paused, Subject: subject, Pending: pending}
}

func (s *Service) Manual(ctx context.Context, id string) (ManualCertificate, error) {
	db := s.DB.SQL()
	c, err := store.GetCertificate(ctx, db, id)
	if err != nil {
		return ManualCertificate{}, err
	}
	subject, err := loadSubject(ctx, db, id)
	if err != nil {
		return ManualCertificate{}, err
	}
	req, err := s.pendingRequest(ctx, db, id)
	if err != nil {
		return ManualCertificate{}, err
	}
	out := manualView(c, subject, req)
	if err := db.QueryRowContext(ctx, `SELECT renewal_csr_cancelled_for IS NOT NULL FROM manual_certificate_profiles WHERE certificate_id=?`,
		id).Scan(&out.RenewalCSRCancelled); err != nil {
		return ManualCertificate{}, err
	}
	out.VersionTrust, err = store.ListManualVersionTrust(ctx, db, id)
	return out, err
}

func loadSubject(ctx context.Context, q store.Querier, id string) (Subject, error) {
	var raw string
	var subject Subject
	err := q.QueryRowContext(ctx, `SELECT subject FROM manual_certificate_profiles WHERE certificate_id=?`, id).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return subject, store.ErrNotFound
	case err != nil:
		return subject, err
	}
	store.DecodeJSON(raw, &subject)
	return subject, nil
}

func (s *Service) pendingRequest(ctx context.Context, q store.Querier, id string) (*Request, error) {
	var r Request
	var at int64
	err := q.QueryRowContext(ctx, `SELECT id,certificate_id,created_ms FROM manual_certificate_requests WHERE certificate_id=? AND version_id IS NULL`, id).
		Scan(&r.ID, &r.CertificateID, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	r.CreatedAt = store.T(at)
	r.Stale = s.Clock.Now().Sub(r.CreatedAt) > 30*24*time.Hour
	return &r, err
}

func (s *Service) saveCSR(ctx context.Context, tx *sql.Tx, actor, certID string, csr []byte, key vault.Secret) (Request, error) {
	r := Request{ID: store.NewID("csr"), CertificateID: certID, CreatedAt: s.Clock.Now()}
	secretID, err := s.Keys.Put(ctx, tx, r.ID, keystore.PurposeCertificateKey, key)
	if err != nil {
		return r, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms) VALUES(?,?,?,?,?)`,
		r.ID, certID, csr, secretID, store.Ms(r.CreatedAt)); err != nil {
		return r, err
	}
	return r, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "manual.csr.created", ObjectType: "certificate", ObjectID: certID,
		Detail: map[string]any{"request": r.ID}})
}

func (s *Service) DownloadCSR(ctx context.Context, actor, certID, requestID string) ([]byte, error) {
	var csr []byte
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT csr_der FROM manual_certificate_requests WHERE id=? AND certificate_id=?`, requestID, certID).Scan(&csr)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "manual.csr.downloaded", ObjectType: "certificate", ObjectID: certID,
			Detail: map[string]any{"request": requestID, "format": "pem"}})
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}

func (s *Service) scheduleRequests(ctx context.Context) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT c.id,v.id FROM manual_certificate_profiles p
 JOIN certificates c ON c.id=p.certificate_id
 JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
 WHERE c.paused=0 AND v.not_after_ms-c.renew_before_days*86400000<=?
 AND (p.renewal_csr_cancelled_for IS NULL OR p.renewal_csr_cancelled_for<>v.id)
 AND NOT EXISTS (SELECT 1 FROM manual_certificate_requests r WHERE r.certificate_id=c.id AND r.version_id IS NULL)
 ORDER BY v.not_after_ms,c.id LIMIT 50`, store.Ms(s.Clock.Now()))
	if err != nil {
		return err
	}
	type renewal struct{ certificate, version string }
	var due []renewal
	for rows.Next() {
		var r renewal
		if err := rows.Scan(&r.certificate, &r.version); err != nil {
			rows.Close()
			return err
		}
		due = append(due, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, r := range due {
		errs = append(errs, s.remind(ctx, r.certificate, r.version))
	}
	return errors.Join(errs...)
}

func (s *Service) remind(ctx context.Context, id, after string) error {
	db := s.DB.SQL()
	profile, err := store.GetCertificate(ctx, db, id)
	if err != nil || profile.Paused {
		return err
	}
	subject, err := loadSubject(ctx, db, id)
	if err != nil {
		return err
	}
	csr, key, err := prepareCSR(pki.KeyPolicy(profile.KeyPolicy), profile.Names, subject)
	if err != nil {
		return err
	}
	defer key.Zero()
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		v, err := store.LatestVersion(ctx, tx, id)
		if err != nil || v.ID != after {
			return err
		}
		c, err := store.GetCertificate(ctx, tx, id)
		if err != nil || c.Paused || v.NotAfter.Sub(s.Clock.Now()) > time.Duration(c.RenewBeforeDays)*24*time.Hour {
			return err
		}
		var cancelled sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT renewal_csr_cancelled_for FROM manual_certificate_profiles WHERE certificate_id=?`, id).
			Scan(&cancelled); err != nil || cancelled.String == v.ID {
			return err
		}
		pending, err := s.pendingRequest(ctx, tx, id)
		if err != nil || pending != nil {
			return err
		}
		r, err := s.saveCSR(ctx, tx, "system", id, csr, key)
		if err != nil {
			return err
		}
		return s.Audit.RaiseAlertWithEvidence(ctx, tx, "certificate", id, cause.ManualCSRReady,
			"A fresh CSR is ready to download and send to the signing CA.", map[string]any{"request": r.ID, "notAfter": v.NotAfter})
	})
}
