package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// acmeRevocationLimit bounds the call. The recorded intent holds the account of
// the CA for twice as long, so it cannot be deleted during the call.
const acmeRevocationLimit = 2 * time.Minute

type acmeTarget struct {
	scope   approval.Scope
	ca      store.CAProfile
	version store.Version
	der     []byte
}

func (s *Service) acmeRevocationTarget(ctx context.Context, q store.Querier, in ApprovalQuestion) (acmeTarget, error) {
	var target acmeTarget
	if in.RevocationReason == nil || !slices.Contains([]int{0, 1, 3, 4, 5}, *in.RevocationReason) {
		return target, invalid("choose a permanent ACME leaf revocation reason")
	}
	v, err := store.GetVersion(ctx, q, in.VersionID)
	if err != nil {
		return target, err
	}
	if v.CertificateID != in.CertificateID {
		return target, store.ErrNotFound
	}
	cert, err := store.GetCertificate(ctx, q, v.CertificateID)
	if err != nil {
		return target, err
	}
	if v.IssuedBy(cert) != in.CAProfileID {
		return target, invalid("select the CA that issued this version")
	}
	ca, err := store.GetCAProfile(ctx, q, in.CAProfileID)
	if err != nil {
		return target, err
	}
	owned, err := store.OwnedACMEVersions(ctx, q, cert.ID)
	if err != nil {
		return target, err
	}
	if !owned[v.ID] || ca.Status != store.StatusOK {
		return target, conflictf("the original ACME order and its active issuing account are required")
	}
	if err := s.Environments.CheckCAProfile(ctx, q, ca); err != nil {
		return target, err
	}
	if blocked, err := store.FingerprintDeliveryBlocked(ctx, q, v.Fingerprint); err != nil {
		return target, err
	} else if blocked {
		return target, conflictf("revocation already requested for this leaf. Check Versions and confirm its status with the CA")
	}
	leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaf) != 1 || pki.Fingerprint(leaf[0]) != v.Fingerprint || leaf[0].SerialNumber.Text(16) != v.Serial {
		return target, conflictf("the saved leaf does not match the issued version")
	}
	if leaf[0].IsCA {
		// Never revoke a CA from the chain. The only exception is a CA
		// certificate issued to the device key and refused for that flag.
		var withheld bool
		err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests r JOIN acme_orders o ON o.job_id=r.job_id
			WHERE o.id=? AND r.certificate_id=? AND r.state='refused' AND r.cause='acme_certificate:ca'
			AND r.key_hash=?)`, v.OrderID, cert.ID, pki.SPKIFingerprint(leaf[0])).Scan(&withheld)
		if err != nil {
			return target, err
		}
		if !withheld {
			return target, conflictf("the saved certificate is a CA")
		}
	}
	now := s.Clock.Now()
	if !now.Before(v.NotAfter) || !now.Before(leaf[0].NotAfter) {
		return target, conflictf("this version has expired")
	}
	target.scope = approval.Scope{Action: approval.ActionACMERevoke, Certificate: cert.ID, CAProfile: ca.ID, Version: v.ID, RevocationReason: *in.RevocationReason}
	target.ca, target.version, target.der = ca, v, leaf[0].Raw
	return target, nil
}

func (a Acting) RevokeACMEVersion(ctx context.Context, certificateID, versionID, caID, fingerprint string, reason int) (store.ACMERevocation, error) {
	var r store.ACMERevocation
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return r, err
	}
	if approval.IsMCP(ctx) {
		return r, authz.ErrRole
	}
	s := a.s
	var target acmeTarget
	event := func(ctx context.Context, tx *sql.Tx, action, grant string) error {
		outcome := audit.OutcomeOK
		if action == "acme.revocation_outcome" && r.State != "revoked" {
			outcome = audit.OutcomeFailed
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, Outcome: outcome, ObjectType: "certificate", ObjectID: certificateID,
			Detail: map[string]any{"version": versionID, "ca_profile": caID, "fingerprint": fingerprint, "reason_code": reason, "outcome": r.State, "approval": grant}})
	}
	var grant string
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		var err error
		target, err = s.acmeRevocationTarget(ctx, tx, ApprovalQuestion{CertificateID: certificateID, VersionID: versionID, CAProfileID: caID, RevocationReason: &reason})
		if err != nil {
			return err
		}
		if fingerprint != target.version.Fingerprint {
			return conflictf("review the exact SHA-256 fingerprint before revoking")
		}
		grant, err = s.Approvals.Admit(ctx, tx, target.scope, a.who.ID, "acme-revoke:"+versionID)
		if err != nil {
			return err
		}
		r = store.ACMERevocation{State: "unknown", Reason: reason, Requested: s.Clock.Now()}
		if err := store.RecordACMEIntent(ctx, tx, target.version, r); err != nil {
			return err
		}
		return event(ctx, tx, "acme.revocation_requested", grant)
	})
	if err != nil {
		return store.ACMERevocation{}, err
	}
	call, end := clock.WithTimeout(ctx, acmeRevocationLimit)
	defer end()
	r.State = s.Issuer.RevokeOwned(call, target.ca, target.der, reason)
	// Finish even if the browser disconnected. A failed commit leaves the
	// original unknown intent and its delivery hold intact.
	finish, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err = s.DB.Tx(finish, func(tx *sql.Tx) error {
		if err := store.FinishACMERevocation(finish, tx, versionID, r.State, s.Clock.Now()); err != nil {
			return err
		}
		return event(finish, tx, "acme.revocation_outcome", grant)
	})
	if err != nil {
		return store.ACMERevocation{}, conflictf("revocation outcome unknown. Check with the CA before taking further action")
	}
	return r, nil
}
