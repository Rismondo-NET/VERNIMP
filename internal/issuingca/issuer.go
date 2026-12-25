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
		approvalID, err := a.Approvals.Check(ctx, tx, job, issueScope(c))
		if err != nil {
			return err
		}
		// Check has decided whether this job needs an approval at all.
		approved, err := approvedPolicy(ctx, tx, c.CAProfileID, approvalID, false)
		if errors.Is(err, errNotApproved) {
			return refuseApproval(nil, err)
		}
		if err != nil {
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
		return a.signLeaf(ctx, tx, job, c, g, p, approved, publicKey, key, nil)
	})
}

func (a *Authority) signLeaf(ctx context.Context, tx *sql.Tx, job engine.Job, c store.Certificate, g store.IssuingCAGeneration, p Policy, approved *Policy, public crypto.PublicKey, key crypto.Signer, csr *CSRLeaf) error {
	if key == nil && c.TemplateID != "" {
		custody, err := store.CertificateKeyCustody(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		if custody.ConnectionID == "" {
			return fmt.Errorf("%w: a named certificate template requires managed issuance", ErrCSRPolicy)
		}
	}
	chain, err := leafChain(g)
	if err != nil {
		return err
	}
	issuer, now := chain[0], a.now()
	order, err := OrderOf(ctx, tx, c, csr)
	if err != nil {
		return err
	}
	if csr != nil {
		public = csr.Request.PublicKey
	}
	_, order.rsa = public.(*rsa.PublicKey)
	template, err := p.decide(approved, chain, now, order)
	if errors.Is(err, errChainEnded) {
		return a.expiryStop(ctx, tx, g, chainExpiry(chain), "the chain has no remaining validity")
	}
	if err != nil {
		return err
	}
	if csr == nil {
		chainEnd := chainExpiry(chain)
		_, why, err := replacementWait(ctx, tx, job.Params["action"], c, order.fields, template, chainEnd, now)
		if err != nil {
			return err
		}
		if why != "" {
			return a.expiryStop(ctx, tx, g, chainEnd, why)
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
	template.SerialNumber, template.SubjectKeyId = serial, ski
	template.CRLDistributionPoints, template.IssuingCertificateURL = []string{g.CRLURL}, []string{g.IssuerURL}
	der, err := x509.CreateCertificate(rand.Reader, template.Certificate, issuer, public, caKey)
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
	if err := template.limit.checkFinished(leaf, chain, now); err != nil {
		return remote.New(remote.Terminal, "the issuing CA discarded the certificate", err)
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

// replacementWait says why a managed certificate would wait for its CA instead
// of being signed at now. Force renewal is exempt. It has no side effects, so
// signing and the policy review both use it.
func replacementWait(ctx context.Context, q store.Querier, action string, c store.Certificate, identity x509.CertificateRequest, next Leaf, chainEnd, now time.Time) (ReplacementWait, string, error) {
	if action == approval.ActionForceRenew {
		return WaitNone, "", nil
	}
	short := chainEnd.Sub(now) < renewalwindow.Headroom(next.validity, c.RenewBeforeDays)
	current, err := store.LatestVersion(ctx, q, c.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return WaitNone, "", err
	}
	// Only a new CA certificate helps if the chain sets the end. A shorter
	// validity does not: that certificate is issued, and the next one follows it.
	sameEnd := err == nil && action == approval.ActionRenew && next.NotAfter.Equal(chainEnd) && !next.NotAfter.After(current.NotAfter)
	if !short && !sameEnd {
		return WaitNone, "", nil
	}
	if err == nil {
		revoked, err := store.IsVersionRevoked(ctx, q, current.ID)
		if err != nil || revoked {
			return WaitNone, "", err
		}
		leaf, err := pki.ParseCertificatesPEM([]byte(current.LeafPEM))
		if err != nil {
			return WaitNone, "", err
		}
		if !slices.Equal(leaf[0].DNSNames, identity.DNSNames) ||
			!slices.EqualFunc(leaf[0].IPAddresses, identity.IPAddresses, net.IP.Equal) ||
			!matchesLeafKeyPolicy(leaf[0].PublicKey, pki.KeyPolicy(c.KeyPolicy)) {
			return WaitNone, "", nil
		}
	}
	if short {
		return WaitShort, "the chain has too little remaining validity for the certificate's renewal window", nil
	}
	return WaitSameEnd, "a new certificate would not extend the current certificate's validity", nil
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
