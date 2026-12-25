package issuingca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/renewalwindow"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

const conditionIssuance = "issuance_failed"

// ParamGeneration names the only CA generation that may sign for the job. An
// order of a CA reissue has it. Any other job follows a renewal of the CA.
const ParamGeneration = "ca_generation"

func (a *Authority) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "sign", Do: a.issue, Reconcile: a.issued}}
}

func (a *Authority) issued(ctx context.Context, job engine.Job) (bool, error) {
	_, err := store.GetVersionByOrder(ctx, a.DB.SQL(), job.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func issueScope(c store.Certificate) approval.Scope {
	return approval.Scope{Certificate: c.ID, CAProfile: c.CAProfileID, DNSProfiles: c.DNSProfileIDs}
}

func (a *Authority) Gate(ctx context.Context, job engine.Job, _ string) error {
	c, err := store.CertificateForJob(ctx, a.DB.SQL(), job.SubjectID, job.ID)
	if err != nil {
		return err
	}
	if err := a.checkProfile(ctx, a.DB.SQL(), c.CAProfileID); err != nil {
		return err
	}
	return a.Approvals.Gate(ctx, job, issueScope(c))
}

func (a *Authority) checkProfile(ctx context.Context, q store.Querier, id string) error {
	p, err := store.CAForWork(ctx, q, id)
	if err != nil {
		return err
	}
	if err := a.Environments.CheckCAProfile(ctx, q, p); err != nil {
		return remote.New(remote.Terminal, "refused", err)
	}
	return nil
}

func (a *Authority) Rejected(context.Context, engine.Job, string, *remote.Error) error {
	return nil // there is no remote credential
}

func (a *Authority) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	return nil, nil // the same job always resolves to the same committed version
}

func (a *Authority) Finished(ctx context.Context, job engine.Job, step string, err error) error {
	if job.State == engine.JobSucceeded {
		return a.Audit.CloseAlert(ctx, a.DB.SQL(), "certificate", job.SubjectID, conditionIssuance)
	}
	if job.CauseCode == cause.ApprovalMissing && job.Params["action"] == approval.ActionRenew {
		return nil
	}
	return a.Audit.RaiseAlert(ctx, a.DB.SQL(), "certificate", job.SubjectID, conditionIssuance, fmt.Sprintf("step %s: %v", step, err))
}

func (a *Authority) issue(ctx context.Context, job engine.Job) error {
	q := a.DB.SQL()
	if _, err := store.GetVersionByOrder(ctx, q, job.ID); !errors.Is(err, store.ErrNotFound) {
		return err
	}
	cert, err := store.CertificateForJob(ctx, q, job.SubjectID, job.ID)
	if err != nil {
		return err
	}
	keyPolicy := pki.KeyPolicy(cert.KeyPolicy)
	if !keyPolicy.Valid() {
		return remote.Errorf(remote.Terminal, "the certificate has an unsupported key policy")
	}
	var key crypto.Signer
	var publicKey crypto.PublicKey
	der, err := store.CertificateRequestForOrder(ctx, q, cert.ID, job.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		key, err = a.generateSigner(keyPolicy)
		if err != nil {
			return err
		}
		publicKey = key.Public()
	case err != nil:
		return err
	default:
		// The names were checked with the request. Only its key is used here.
		publicKey, err = pki.RequestedKey(der)
		if err != nil || pki.KeyPolicyOf(publicKey) != keyPolicy {
			return remote.Errorf(remote.Terminal, "the CSR public key does not match the certificate key policy")
		}
	}
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := store.GetVersionByOrder(ctx, tx, job.ID); !errors.Is(err, store.ErrNotFound) {
			return err
		}
		c, err := store.CertificateForJob(ctx, tx, job.SubjectID, job.ID)
		if err != nil {
			return err
		}
		if c.KeyPolicy != cert.KeyPolicy {
			return remote.Errorf(remote.Retryable, "the certificate key policy changed while preparing issuance")
		}
		if c.TemplateVersionID != job.Params[templates.JobVersionParam] {
			return remote.Errorf(remote.Terminal, "the certificate template changed after this job was submitted")
		}
		if err := a.checkProfile(ctx, tx, c.CAProfileID); err != nil {
			return err
		}
		if _, err := a.Approvals.Check(ctx, tx, job, issueScope(c)); err != nil {
			return err
		}
		g, err := store.ActiveIssuingCAGeneration(ctx, tx, c.CAProfileID)
		if errors.Is(err, store.ErrNotFound) {
			return remote.Errorf(remote.Terminal, "the issuing CA does not have an active certificate")
		}
		if err != nil {
			return err
		}
		if reviewed := job.Params[ParamGeneration]; reviewed != "" && reviewed != g.ID {
			return remote.Errorf(remote.Terminal, "The CA was renewed after this certificate was reviewed. Nothing was signed. The certificate needs a new review: start another reissue for it.")
		}
		p, err := loadPolicy(ctx, tx, c.CAProfileID)
		if err != nil {
			return err
		}
		return a.signLeaf(ctx, tx, job, c, g, p, publicKey, key, nil)
	})
}

func (a *Authority) signLeaf(ctx context.Context, tx *sql.Tx, job engine.Job, c store.Certificate, g store.IssuingCAGeneration, p Policy, public crypto.PublicKey, key crypto.Signer, csr *CSRLeaf) error {
	if key == nil && c.TemplateID != "" {
		custody, err := store.CertificateKeyCustody(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		if custody.ConnectionID == "" {
			return fmt.Errorf("%w: a named certificate template requires managed issuance", ErrCSRPolicy)
		}
	}
	policy, err := store.CheckCertificateTemplate(ctx, tx, c)
	if err != nil {
		var refusal *templates.Refusal
		if errors.As(err, &refusal) {
			return remote.New(remote.Terminal, "certificate template refused issuance", err)
		}
		return err
	}
	fields, err := leafIdentity(c, csr)
	if err != nil {
		return remote.New(remote.Terminal, "invalid certificate identity", err)
	}
	chain, err := leafChain(g)
	if err != nil {
		return err
	}
	issuer := chain[0]
	if csr != nil {
		public = csr.Request.PublicKey
	}
	if err := allowedLeafNames(p, chain, fields.DNSNames, fields.IPAddresses); err != nil {
		return remote.New(remote.Terminal, "issuing CA refused certificate names", err)
	}
	now := a.Clock.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-5 * time.Minute)
	days := p.LeafValidityDays
	if policy.ValidityDays > 0 {
		days = min(days, policy.ValidityDays)
	}
	validity := time.Duration(days) * day
	chainEnd := chainExpiry(chain)
	notAfter := now.Add(validity)
	if c.TemplateID != "" {
		// Count backdating against the configured validity of a named template.
		notAfter = notBefore.Add(validity)
	}
	if chainEnd.Before(notAfter) {
		notAfter = chainEnd
	}
	if !now.Before(chainEnd) {
		return a.expiryStop(ctx, tx, g, chainEnd, "the chain has no remaining validity")
	}
	if action := job.Params["action"]; csr == nil && action != approval.ActionForceRenew {
		if err := a.checkReplacementValidity(ctx, tx, action, c, fields, g, notAfter, chainEnd, validity, now); err != nil {
			return err
		}
	}
	if csr != nil {
		var start time.Time
		start, notAfter, err = csr.window(now, chainEnd, p.LeafValidityDays)
		if err != nil {
			return err
		}
		// Otherwise it stays backdated like every other certificate, because the
		// clock of a device is often a little slow. That counts against the
		// validity: some clients refuse a certificate that is longer by a second.
		length := time.Duration(csr.ValidityDays) * day
		if csr.NotBefore != nil {
			notBefore = start
		} else if csr.NotAfter != nil {
			// The requested end stays, so the start moves instead.
			if earliest := notAfter.Add(-length); notBefore.Before(earliest) {
				notBefore = earliest
			}
		} else if end := notBefore.Add(length); end.Before(notAfter) {
			notAfter = end
		}
	}
	for _, parent := range chain {
		if now.Before(parent.NotBefore) || !now.Before(parent.NotAfter) {
			return remote.Errorf(remote.Terminal, "the issuing CA chain is outside its validity period")
		}
		if parent.NotBefore.After(notBefore) {
			notBefore = parent.NotBefore
		}
	}
	var usages x509.KeyUsage
	for _, u := range p.KeyUsages {
		switch u {
		case "digital_signature":
			usages |= x509.KeyUsageDigitalSignature
		case "key_encipherment":
			if _, rsaLeaf := public.(*rsa.PublicKey); rsaLeaf {
				usages |= x509.KeyUsageKeyEncipherment
			}
		}
	}
	caKey, err := a.signer(ctx, tx, g, issuer)
	if err != nil {
		return remote.New(remote.Terminal, "issuing CA signer", err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		return err
	}
	ski, err := pki.SubjectKeyID(public)
	if err != nil {
		return err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: fields.Subject,
		DNSNames: fields.DNSNames, IPAddresses: fields.IPAddresses, NotBefore: notBefore, NotAfter: notAfter, SubjectKeyId: ski, BasicConstraintsValid: true, KeyUsage: usages, ExtKeyUsage: p.extendedKeyUsages(),
		CRLDistributionPoints: []string{g.CRLURL}, IssuingCertificateURL: []string{g.IssuerURL}}
	if c.TemplateID != "" {
		if err := applyTemplateUsageBounds(template, p, chain, policy); err != nil {
			return remote.New(remote.Terminal, "certificate template exceeds CA policy", err)
		}
	}
	if csr != nil && csr.Enrolled != nil {
		if err := csr.Enrolled.apply(template, p, chain); err != nil {
			return err
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, caKey)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if csr != nil && csr.Enrolled != nil {
		if err := checkChainConstraints(leaf, chain, now); err != nil {
			return err
		}
	}
	secretID := ""
	if key != nil {
		secret, err := pki.MarshalPKCS8(key)
		if err != nil {
			return err
		}
		defer secret.Zero()
		secretID, err = a.Keys.Put(ctx, tx, job.ID, keystore.PurposeCertificateKey, secret)
		if err != nil {
			return err
		}
	}
	// The root is a trust anchor, not part of the chain sent by a TLS server.
	v := store.Version{ID: store.NewID("ver"), CertificateID: c.ID, OrderID: job.ID,
		LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), ChainPEM: string(pki.EncodeCertificatesPEM(chain[:len(chain)-1]...)),
		KeySecretID: secretID, Serial: serial.Text(16), Fingerprint: pki.Fingerprint(leaf),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Created: now}
	if err := store.CreateVersion(ctx, tx, v); err != nil {
		return err
	}
	if err := store.RecordIssuingCAVersion(ctx, tx, g, v); err != nil {
		return err
	}
	actor := "system"
	detail := map[string]any{"version": v.ID, "fingerprint": v.Fingerprint, "not_after": v.NotAfter.Format(time.RFC3339), "issuing_ca_generation": g.ID}
	if c.TemplateID != "" {
		detail["template"] = c.TemplateID
		detail["template_version"] = c.TemplateVersionID
	}
	if csr != nil {
		actor = csr.Actor
		if csr.RequestID != "" {
			detail["csr_request"] = csr.RequestID
		}
		if csr.ApprovalID != "" {
			detail["approval"] = csr.ApprovalID
		}
	}
	return a.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "version.issued", ObjectType: "certificate", ObjectID: c.ID, Detail: detail})
}

func leafIdentity(c store.Certificate, csr *CSRLeaf) (x509.CertificateRequest, error) {
	if csr == nil && c.Identity != nil {
		return c.Identity.RequestFields()
	}
	fields := x509.CertificateRequest{DNSNames: c.Names}
	if csr != nil {
		fields.DNSNames, fields.IPAddresses = csr.DNSNames, csr.IPAddresses
	}
	if csr != nil && csr.Enrolled != nil {
		return fields, nil // apply sets the reviewed subject
	}
	if len(fields.DNSNames)+len(fields.IPAddresses) == 0 {
		return x509.CertificateRequest{}, errors.New("the certificate has no DNS names")
	}
	if len(fields.DNSNames) != 0 && len(fields.DNSNames[0]) <= 64 {
		fields.Subject.CommonName = fields.DNSNames[0]
	}
	return fields, nil
}

func (a *Authority) checkReplacementValidity(ctx context.Context, tx *sql.Tx, action string, c store.Certificate, identity x509.CertificateRequest, g store.IssuingCAGeneration, notAfter, chainEnd time.Time, validity time.Duration, now time.Time) error {
	short := chainEnd.Sub(now) < renewalwindow.Headroom(validity, c.RenewBeforeDays)
	current, err := store.LatestVersion(ctx, tx, c.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	sameEnd := err == nil && action == approval.ActionRenew && !notAfter.After(current.NotAfter)
	if !short && !sameEnd {
		return nil
	}
	if err == nil {
		revoked, err := store.IsVersionRevoked(ctx, tx, current.ID)
		if err != nil || revoked {
			return err
		}
		leaf, err := pki.ParseCertificatesPEM([]byte(current.LeafPEM))
		if err != nil {
			return err
		}
		if !slices.Equal(leaf[0].DNSNames, identity.DNSNames) ||
			!slices.EqualFunc(leaf[0].IPAddresses, identity.IPAddresses, net.IP.Equal) ||
			!matchesLeafKeyPolicy(leaf[0].PublicKey, pki.KeyPolicy(c.KeyPolicy)) {
			return nil
		}
	}
	if short {
		return a.expiryStop(ctx, tx, g, chainEnd, "the chain has too little remaining validity for the certificate's renewal window")
	}
	return a.expiryStop(ctx, tx, g, chainEnd, "a new certificate would not extend the current certificate's validity")
}

func matchesLeafKeyPolicy(publicKey crypto.PublicKey, policy pki.KeyPolicy) bool {
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		return policy == pki.ECDSAP256 && key.Params().BitSize == 256
	case *rsa.PublicKey:
		return policy == pki.RSA3072 && key.N.BitLen() == 3072
	default:
		return false
	}
}
