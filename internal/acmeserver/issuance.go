package acmeserver

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	SourceACME = "acme_server"
	SourceCSR  = "csr"
)

type InventorySource struct {
	Source        string `json:"source,omitempty"`
	ACMEProfileID string `json:"acmeProfileId,omitempty"`
	ACMEAccountID string `json:"acmeAccountId,omitempty"`
	SCEPProfileID string `json:"scepProfileId,omitempty"`
	// ConfirmedByIntune says that Intune confirmed the names in the newest version.
	ConfirmedByIntune bool `json:"namesConfirmedByIntune,omitempty"`
}

// CertificateSource names the enrollment a client holds the key of.
func CertificateSource(ctx context.Context, q store.Querier, id string) (InventorySource, error) {
	all, err := CertificateSources(ctx, q, []string{id})
	return all[id], err
}

// CertificateSources reads several certificates at once. One whose key VERNIMP
// holds has no entry.
func CertificateSources(ctx context.Context, q store.Querier, ids []string) (map[string]InventorySource, error) {
	rows, err := q.QueryContext(ctx, `SELECT certificate_id,source,COALESCE(profile_id,''),COALESCE(account_id,''),'',0 FROM csr_enrollments WHERE certificate_id IN (SELECT value FROM json_each(?1))
		UNION ALL SELECT q.certificate_id,COALESCE(json_extract(p.policy,'$.protocol'),'scep'),'','',p.id,
			CASE WHEN json_extract(p.policy,'$.authorization')='intune' AND COALESCE(json_extract(p.policy,'$.protocol'),'scep')<>'est'
				AND json_type(p.policy,'$.names.intune')='array' AND json_array_length(p.policy,'$.names.intune')>0
			THEN COALESCE((SELECT n.challenge_hash<>'' FROM scep_requests n
				WHERE n.certificate_id=q.certificate_id AND n.state='issued' ORDER BY n.created_ms DESC,n.rowid DESC LIMIT 1),0) ELSE 0 END
			FROM scep_requests q JOIN scep_profiles p ON p.id=q.profile_id
			WHERE q.certificate_id IN (SELECT value FROM json_each(?1))`, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]InventorySource{}
	for rows.Next() {
		var id string
		var src InventorySource
		if err := rows.Scan(&id, &src.Source, &src.ACMEProfileID, &src.ACMEAccountID, &src.SCEPProfileID, &src.ConfirmedByIntune); err != nil {
			return nil, err
		}
		if _, first := out[id]; !first {
			out[id] = src
		}
	}
	return out, rows.Err()
}

func leafRequest(c parsedCSR, days int, before, after *time.Time, actor string) issuingca.CSRLeaf {
	req := issuingca.CSRLeaf{Request: c.Request, ValidityDays: days, NotBefore: before, NotAfter: after, Actor: actor}
	for _, id := range c.IDs {
		if id.Type == "dns" {
			req.DNSNames = append(req.DNSNames, id.Value)
		} else {
			req.IPAddresses = append(req.IPAddresses, net.ParseIP(id.Value))
		}
	}
	return req
}

func (s *Server) newCertificate(ctx context.Context, tx *sql.Tx, csr parsedCSR, caID, environment string) (store.Certificate, error) {
	id := store.NewID("cert")
	names := make([]string, 0, len(csr.IDs))
	for _, id := range csr.IDs {
		names = append(names, id.Value)
	}
	c := store.Certificate{ID: id, Name: names[0] + " (" + id + ")", Names: names, CAProfileID: caID,
		KeyPolicy: csr.KeyType, RenewBeforeDays: 30, Paused: true, Environment: environment, Created: s.now()}
	return c, store.CreateCertificate(ctx, tx, c)
}

func (s *Server) finalize(r signedRequest) (response, error) {
	var in struct {
		CSR string `json:"csr"`
	}
	if err := strictJSON(r.payload, &in); err != nil {
		return response{}, malformed("provide a base64url DER CSR")
	}
	der, err := encoding.DecodeString(in.CSR)
	if err != nil {
		return response{}, problem(400, "badCSR", "invalid CSR encoding")
	}
	o, err := s.ownedOrder(r, r.id)
	if err != nil {
		return response{}, err
	}
	sum := sha256.Sum256(der)
	hash := encoding.EncodeToString(sum[:])
	if o.VersionID != "" {
		if o.csrHash != hash {
			return response{}, problem(400, "badCSR", "this order was finalized with a different CSR")
		}
		return s.orderResponse(r, o)
	}
	if err := s.requireWork(r.ctx, r.tx); err != nil {
		return response{}, err
	}
	if err := s.checkEnvironment(r.ctx, r.tx, r.profile); err != nil {
		return response{}, err
	}
	grant, err := s.enrollmentGrant(r.ctx, r.tx, r.profile, r.account.EABID)
	if err != nil {
		return response{}, err
	}
	auths, err := orderAuths(r.ctx, r.tx, o.ID)
	if err != nil {
		return response{}, err
	}
	s.orderState(&o, auths)
	if o.Status != "ready" {
		return response{}, problem(403, "orderNotReady", "all authorizations must be valid before finalizing")
	}
	csr, err := checkCSR(der, o.Identifiers, r.profile.KeyTypes)
	if err != nil {
		return response{}, problem(400, "badCSR", err.Error())
	}
	c, err := enrolledCertificate(r.ctx, r.tx, o)
	newEnrollment := errors.Is(err, store.ErrNotFound)
	if newEnrollment {
		c, err = s.newCertificate(r.ctx, r.tx, csr, r.profile.CAID, r.profile.Environment)
	}
	if err != nil {
		return response{}, err
	}
	leaf := leafRequest(csr, r.profile.ValidityDays, o.NotBefore, o.NotAfter, o.AccountID)
	leaf.ApprovalID = grant
	v, err := s.ca.IssueCSR(r.ctx, r.tx, o.ID, c, leaf)
	if errors.Is(err, issuingca.ErrCSRPolicy) {
		return response{}, problem(400, "badCSR", err.Error())
	}
	if err != nil {
		return response{}, err
	}
	if newEnrollment {
		if _, err := r.tx.ExecContext(r.ctx, `INSERT INTO csr_enrollments(certificate_id,source,profile_id,account_id,version_id)
			VALUES(?,'acme_server',?,?,?)`, c.ID, o.ProfileID, o.AccountID, v.ID); err != nil {
			return response{}, err
		}
	} else if c.KeyPolicy != csr.KeyType {
		if _, err := r.tx.ExecContext(r.ctx, "UPDATE certificates SET key_policy=? WHERE id=?", csr.KeyType, c.ID); err != nil {
			return response{}, err
		}
	}
	if _, err := r.tx.ExecContext(r.ctx, "UPDATE acmes_orders SET version_id=?,csr_hash=? WHERE id=?", v.ID, hash, o.ID); err != nil {
		return response{}, err
	}
	if grant != "" {
		if err := s.ca.Approvals.RecordACMEEnrollment(r.ctx, r.tx, grant, o.ProfileID, o.AccountID, v.ID); err != nil {
			return response{}, err
		}
	}
	if err := s.closeRecoveredValidationAlert(r.ctx, r.tx, o); err != nil {
		return response{}, err
	}
	o.VersionID, o.csrHash = v.ID, hash
	return s.orderResponse(r, o)
}

func (s *Server) certificateResponse(r signedRequest) (response, error) {
	if err := postAsGet(r); err != nil {
		return response{}, err
	}
	o, err := s.ownedOrder(r, r.id)
	if err != nil {
		return response{}, err
	}
	if o.VersionID == "" {
		return response{}, missingResource
	}
	v, err := store.GetVersion(r.ctx, r.tx, o.VersionID)
	if err != nil {
		return response{}, err
	}
	chain, err := issuingca.CompletePEM(r.ctx, r.tx, v)
	if err != nil {
		return response{}, err
	}
	if err := s.event(r.ctx, r.tx, r.account.ID, "acme.certificate_downloaded", "certificate", v.CertificateID, map[string]any{"version": v.ID}); err != nil {
		return response{}, err
	}
	return response{status: 200, chain: chain}, nil
}

func (s *Server) revokeCert(r signedRequest) (response, error) {
	var in struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}
	if strictJSON(r.payload, &in) != nil {
		return response{}, malformed("provide a DER certificate and optional reason")
	}
	switch in.Reason {
	case 0, 1, 2, 3, 4, 5, 9, 10:
	default:
		return response{}, problem(400, "badRevocationReason", "select a supported permanent revocation reason")
	}
	der, err := encoding.DecodeString(in.Certificate)
	if err != nil {
		return response{}, malformed("invalid certificate encoding")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return response{}, malformed("the certificate is invalid")
	}
	var account, version string
	err = r.tx.QueryRowContext(r.ctx, `SELECT o.account_id,v.id FROM acmes_orders o JOIN versions v ON v.id=o.version_id
  WHERE o.profile_id=? AND v.fingerprint=?`, r.profile.ID, pki.Fingerprint(cert)).Scan(&account, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return response{}, unauthorized
	}
	if err != nil {
		return response{}, err
	}
	actor := r.account.ID
	if actor != "" {
		if actor != account {
			return response{}, unauthorized
		}
	} else {
		key, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !key.Equal(r.jwk.Key) {
			return response{}, unauthorized
		}
		actor = "certificate-key:" + version
	}
	if _, err := store.GetIssuingRevocation(r.ctx, r.tx, version); err == nil {
		return response{}, problem(400, "alreadyRevoked", "the certificate is already revoked")
	} else if !errors.Is(err, store.ErrNotFound) {
		return response{}, err
	}
	if err := s.requireWork(r.ctx, r.tx); err != nil {
		return response{}, err
	}
	ca, err := store.GetCAProfile(r.ctx, r.tx, r.profile.CAID)
	if err != nil {
		return response{}, err
	}
	anchorErr := s.ca.Environments.CheckCAProfile(r.ctx, r.tx, ca)
	if anchorErr != nil && !errors.Is(anchorErr, authz.ErrEnvironment) {
		return response{}, anchorErr
	}
	target, err := store.GetIssuingRevocationTarget(r.ctx, r.tx, version)
	if err != nil {
		return response{}, err
	}
	if target.CAProfileID != ca.ID || !s.now().Before(target.NotAfter) {
		return response{}, unauthorized
	}
	sc := approval.Scope{Action: approval.ActionCARevoke, CAProfile: ca.ID, Version: version, Certificate: target.CertificateID,
		CAProduction: r.profile.Environment == store.EnvProduction || errors.Is(anchorErr, authz.ErrEnvironment)}
	if _, err := s.ca.Approvals.Admit(r.ctx, r.tx, sc, actor, "acme:revoke:"+version); err != nil {
		if errors.Is(err, approval.ErrRequired) {
			return response{}, problem(403, "unauthorized", "this production revocation requires a single-use console approval")
		}
		return response{}, err
	}
	if err := store.RecordIssuingRevocation(r.ctx, r.tx, store.IssuingRevocation{IssuingRevocationTarget: target, ReasonCode: in.Reason, Revoked: s.now()}); err != nil {
		return response{}, err
	}
	err = s.event(r.ctx, r.tx, actor, "version.revocation_recorded", "certificate", target.CertificateID, map[string]any{
		"version": version, "ca_profile": ca.ID, "generation": target.Generation, "reason_code": in.Reason})
	return response{status: 200}, err
}

type CSRInput struct {
	CAID           string  `json:"caId"`
	PEM            string  `json:"pem"`
	ValidityDays   int     `json:"validityDays"`
	MachineDNSName *string `json:"machineDnsName,omitempty"`
}

const csrDraftLifetime = store.CSRDraftLifetime

type CSRPreview struct {
	CertificateID string   `json:"certificateId"`
	CAID          string   `json:"caId"`
	Names         []string `json:"names"`
	KeyType       string   `json:"keyType"`
	ValidityDays  int      `json:"validityDays"`
	Environment   string   `json:"environment"`
	VersionID     string   `json:"versionId,omitempty"`
}

// CSRRequest returns only the reviewed metadata, never the submitted CSR.
func (s *Server) CSRRequest(ctx context.Context, id string) (CSRPreview, error) {
	var out CSRPreview
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = s.csrRequest(ctx, tx, id)
		return err
	})
	return out, err
}

func (s *Server) csrRequest(ctx context.Context, tx *sql.Tx, id string) (CSRPreview, error) {
	var out CSRPreview
	err := tx.QueryRowContext(ctx, `SELECT v.certificate_id,r.key_type,r.validity_days,v.id FROM csr_request_results r
		JOIN versions v ON v.id=r.version_id WHERE r.request_id=?`, id).
		Scan(&out.CertificateID, &out.KeyType, &out.ValidityDays, &out.VersionID)
	if errors.Is(err, sql.ErrNoRows) {
		out.CertificateID = id
		err = tx.QueryRowContext(ctx, `SELECT validity_days,COALESCE(version_id,'') FROM csr_enrollments
			WHERE certificate_id=? AND source='csr'`, id).Scan(&out.ValidityDays, &out.VersionID)
	}
	if err != nil {
		return out, notFound(err)
	}
	c, err := store.GetCertificate(ctx, tx, out.CertificateID)
	if err != nil {
		return out, err
	}
	if out.VersionID == "" && !s.now().Before(c.Created.Add(csrDraftLifetime)) {
		return CSRPreview{}, store.ErrNotFound
	}
	out.CAID, out.Names, out.Environment = c.CAProfileID, c.Names, c.Environment
	if out.KeyType == "" {
		out.KeyType = c.KeyPolicy
	}
	return out, nil
}

// PrepareCSR records the immutable public CSR to which an approval can refer.
func (s *Server) PrepareCSR(ctx context.Context, actor string, in CSRInput) (CSRPreview, error) {
	der, err := pki.DecodeCSRPEM([]byte(in.PEM))
	if err != nil {
		return CSRPreview{}, input(err.Error())
	}
	csr, err := parseCSR(der)
	if err != nil {
		return CSRPreview{}, input(err.Error())
	}
	if len(csr.Request.IPAddresses) != 0 {
		return CSRPreview{}, input("manual CSR signing supports DNS names; use an IP-enabled ACME profile for IP addresses")
	}
	var out CSRPreview
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		ca, err := s.issuanceCA(ctx, tx, in.CAID)
		if err != nil {
			return err
		}
		// Machine enrollment narrows the ordinary CSR path. Only the signed
		// SAN is stored, never an identity supplied separately by the operator.
		if in.MachineDNSName != nil {
			name := *in.MachineDNSName
			if !namepolicy.ValidDNSName(name) || len(csr.Request.DNSNames) != 1 || !strings.EqualFold(name, csr.Request.DNSNames[0]) {
				return input("the CSR must contain only the expected machine DNS name as its subject alternative name")
			}
			policy, err := s.ca.LeafPolicy(ctx, tx, ca.ID)
			if err != nil {
				return err
			}
			if (policy.EKUTemplate != "tls_client" && policy.EKUTemplate != "tls_both") || !slices.Contains(policy.KeyUsages, "digital_signature") {
				return input("choose a CA that allows client authentication and digital signatures by default")
			}
		}
		leaf := leafRequest(csr, in.ValidityDays, nil, nil, actor)
		if err := s.ca.CheckCSRLeaf(ctx, tx, ca.ID, leaf); err != nil {
			if errors.Is(err, issuingca.ErrCSRPolicy) {
				return input(err.Error())
			}
			return err
		}
		c, err := s.newCertificate(ctx, tx, csr, ca.ID, ca.Environment)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO csr_enrollments(certificate_id,source,csr_der,validity_days,requested_by)
   VALUES(?,'csr',?,?,?)`, c.ID, der, in.ValidityDays, actor); err != nil {
			return err
		}
		out = CSRPreview{CertificateID: c.ID, CAID: ca.ID, Names: c.Names, KeyType: c.KeyPolicy, ValidityDays: in.ValidityDays, Environment: ca.Environment}
		return s.event(ctx, tx, actor, "csr.prepared", "certificate", c.ID, map[string]any{"ca_profile": ca.ID, "identifiers": c.Names, "validity_days": in.ValidityDays})
	})
	return out, err
}

func (s *Server) SignCSR(ctx context.Context, actor, id string) (CSRPreview, error) {
	var out CSRPreview
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = s.csrRequest(ctx, tx, id)
		if err != nil || out.VersionID != "" {
			return err
		}
		var der []byte
		var requester string
		err = tx.QueryRowContext(ctx, `SELECT csr_der,requested_by FROM csr_enrollments
   WHERE certificate_id=? AND source='csr'`, id).Scan(&der, &requester)
		if err != nil {
			return notFound(err)
		}
		c, err := store.GetCertificate(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		ca, err := s.issuanceCA(ctx, tx, c.CAProfileID)
		if err != nil {
			return err
		}
		if ca.Environment != c.Environment {
			return fmt.Errorf("%w: the issuing CA's environment changed; prepare a new request", ErrConflict)
		}
		csr, err := parseCSR(der)
		if err != nil {
			return err
		}
		sc := approval.Scope{Action: approval.ActionIssue, Certificate: c.ID, CAProfile: c.CAProfileID}
		approvalID, err := s.ca.Approvals.Admit(ctx, tx, sc, actor, "csr:sign:"+c.ID)
		if err != nil {
			return err
		}
		inventory, err := csrInventory(ctx, tx, c, requester)
		if err != nil {
			return err
		}
		leaf := leafRequest(csr, out.ValidityDays, nil, nil, actor)
		leaf.RequestID, leaf.ApprovalID = c.ID, approvalID
		v, err := s.ca.IssueCSR(ctx, tx, "csr:"+c.ID, inventory, leaf)
		if errors.Is(err, issuingca.ErrCSRPolicy) {
			return input(err.Error())
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO csr_request_results(request_id,version_id,key_type,validity_days)
			VALUES(?,?,?,?)`, c.ID, v.ID, csr.KeyType, out.ValidityDays); err != nil {
			return err
		}
		if inventory.ID == c.ID {
			if _, err := tx.ExecContext(ctx, "UPDATE csr_enrollments SET version_id=? WHERE certificate_id=?", v.ID, c.ID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, "UPDATE certificates SET key_policy=? WHERE id=?", csr.KeyType, inventory.ID); err != nil {
				return err
			}
			if err := deleteCSRDraft(ctx, tx, c.ID); err != nil {
				return err
			}
		}
		out.CertificateID, out.VersionID = inventory.ID, v.ID
		return nil
	})
	return out, err
}

func (s *Server) DownloadCSR(ctx context.Context, actor, id, format string) ([]byte, string, error) {
	var data []byte
	var mime string
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		request, err := s.csrRequest(ctx, tx, id)
		if err != nil {
			return err
		}
		if request.VersionID == "" {
			return store.ErrNotFound
		}
		v, err := store.GetVersion(ctx, tx, request.VersionID)
		if err != nil {
			return err
		}
		switch format {
		case "pem":
			full, err := issuingca.CompletePEM(ctx, tx, v)
			if err != nil {
				return err
			}
			data, mime = []byte(full), "application/x-pem-file"
		case "der":
			b, _ := pem.Decode([]byte(v.LeafPEM))
			if b == nil {
				return errors.New("the issued leaf is not available")
			}
			data, mime = b.Bytes, "application/pkix-cert"
		default:
			return input("choose pem or der")
		}
		return s.event(ctx, tx, actor, "csr.certificate_downloaded", "certificate", v.CertificateID, map[string]any{"version": v.ID, "format": format})
	})
	return data, mime, err
}
