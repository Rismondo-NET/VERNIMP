package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"reflect"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// maxTrustedRoots bounds the CA certificates of one connection profile: the
// old and the new one overlap for a while, a whole trust store is a mistake.
const maxTrustedRoots = 16

// TrustedCertificate is a CA certificate a connection accepts, for comparison.
type TrustedCertificate struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"notAfter"`
}

func trustedCertificates(certs []*x509.Certificate) []TrustedCertificate {
	out := make([]TrustedCertificate, 0, len(certs))
	for _, c := range certs {
		out = append(out, TrustedCertificate{Subject: c.Subject.String(), Issuer: c.Issuer.String(), Fingerprint: pki.Fingerprint(c), NotAfter: c.NotAfter})
	}
	return out
}

// parseTrustedRoots reads the certificates and drops repeated ones. Anything
// else in the text, a private key for example, is never stored.
func parseTrustedRoots(text string) ([]*x509.Certificate, error) {
	certs, err := pki.ParseCertificatesPEM([]byte(text))
	if err != nil {
		return nil, invalid("enter the CA certificate in PEM format, from BEGIN CERTIFICATE to END CERTIFICATE")
	}
	seen := map[string]bool{}
	var out []*x509.Certificate
	for _, c := range certs {
		if fp := pki.Fingerprint(c); !seen[fp] {
			seen[fp] = true
			out = append(out, c)
		}
	}
	if len(out) > maxTrustedRoots {
		return nil, invalid("at most %d CA certificates are accepted", maxTrustedRoots)
	}
	return out, nil
}

// trustedRootsProfile reads a connection that is verified by a CA certificate.
func (s *Service) trustedRootsProfile(ctx context.Context, q store.Querier, id string) (store.ConnectionProfile, error) {
	p, err := store.GetConnectionProfile(ctx, q, id)
	if err != nil {
		return p, err
	}
	a, err := s.Adapters.Get(p.Adapter)
	if err != nil {
		return p, err
	}
	m := a.Manifest()
	if m.Connection != nil || m.Capabilities.AsyncExternalActor || m.Capabilities.InProcess {
		return p, invalid("this connection does not use a CA certificate of its own")
	}
	if p.TrustedRootsPEM == "" {
		return p, invalid("this connection is verified by its pinned keys. Replace those instead")
	}
	return p, nil
}

// doReplaceConnectionTrustedRoots replaces the CA certificates a connection
// accepts. The device has to answer over the new ones, and as the device this
// connection knows, before anything is saved. Pinned keys stay as they are.
// The approval is the one for replacing pins: both decide which device gets
// the credential.
func (s *Service) doReplaceConnectionTrustedRoots(ctx context.Context, actor, id, rootsPEM string) error {
	db := s.DB.SQL()
	p, err := s.trustedRootsProfile(ctx, db, id)
	if err != nil {
		return err
	}
	certs, err := parseTrustedRoots(rootsPEM)
	if err != nil {
		return err
	}
	next := string(pki.EncodeCertificatesPEM(certs...))
	before, err := pki.ParseCertificatesPEM([]byte(p.TrustedRootsPEM))
	if err != nil {
		before = nil // replacing an unreadable list repairs it
	}
	if string(pki.EncodeCertificatesPEM(before...)) == next {
		return conflictf("this connection already accepts exactly these CA certificates")
	}
	release, ok := s.Engine.TryReadLock(store.DeviceLockKey(p))
	if !ok {
		return conflictf("this connection is busy. Wait until its current check or delivery finishes")
	}
	defer release()
	if err := trustChangeHeld(ctx, db, p, "CA certificate"); err != nil {
		return err
	}
	scope, err := s.connectionChangeScope(ctx, db, approval.ActionPinChange, p)
	if err != nil {
		return err
	}
	need, err := s.Approvals.Need(ctx, db, scope)
	if err != nil {
		return err
	}
	if !need.Covered() {
		return &approval.RequiredError{Scope: scope, Need: need}
	}
	event := audit.Event{Actor: actor, Action: "connection_profile.trusted_roots_check", ObjectType: "connection_profile", ObjectID: id,
		Detail: map[string]any{"before": trustedCertificates(before), "after": trustedCertificates(certs), "environment": p.Environment}}
	intent := event
	intent.Action += ".intent"
	if err := s.Audit.Append(ctx, intent); err != nil {
		return err
	}
	bounded, cancel := clock.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	identity, err := s.Deployer.CheckDeviceTrust(bounded, p, next)
	if why := trustCheckFailure(p, identity, err); why != "" {
		event.Outcome = audit.OutcomeFailed
		event.Detail["reason"] = why
		if err := s.Audit.Append(context.WithoutCancel(ctx), event); err != nil {
			return err
		}
		return conflictf("%s Nothing was changed", why)
	}
	checked := event
	event.Action = "connection_profile.trusted_roots_replaced"
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		now, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, p) {
			return conflictf("the connection changed during the check. Review it again")
		}
		if err := trustChangeHeld(ctx, tx, now, "CA certificate"); err != nil {
			return err
		}
		current, err := s.connectionChangeScope(ctx, tx, approval.ActionPinChange, now)
		if err != nil {
			return err
		}
		if _, err := s.Approvals.Admit(ctx, tx, current, actor, "connection_profile:"+id); err != nil {
			return err
		}
		if err := store.SetConnectionTrustedRoots(ctx, tx, id, next); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, event)
	})
	if err == nil {
		return nil
	}
	// The system was asked, so the history says how that ended even when the
	// request is gone. The answer to the request stays the refusal itself.
	checked.Outcome = audit.OutcomeFailed
	checked.Detail["reason"] = "The system passed the check, but the new CA certificates were not saved. The connection keeps the CA certificates it had."
	if auditErr := s.Audit.Append(context.WithoutCancel(ctx), checked); auditErr != nil {
		return errors.Join(err, auditErr)
	}
	return err
}

// trustCheckFailure says in words why the device did not pass the check with
// the new CA certificates, or "" when it did.
func trustCheckFailure(p store.ConnectionProfile, identity string, err error) string {
	var refused *remote.Error
	switch {
	case errors.Is(err, netguard.ErrUntrusted):
		return "The certificate of " + p.Host + " does not lead to the new CA certificate, has expired or does not name that host."
	case errors.As(err, &refused) && refused.Kind == remote.Unauthorized:
		return "The system accepted the connection but refused the saved credential. Replace the credential first."
	case errors.As(err, &refused) && refused.Kind == remote.RateLimited:
		return "The system asked VERNIMP to wait. Try again later."
	case err != nil:
		return "VERNIMP could not read the system over the new CA certificate. Check that it is reachable."
	case identity == "" || p.DeviceIdentity != "" && identity != p.DeviceIdentity:
		return "Another device answered at this address."
	}
	return ""
}
