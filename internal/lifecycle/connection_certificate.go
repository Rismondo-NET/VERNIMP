package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"reflect"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const connectionCertificateExpiry = "connection_certificate_expiry"

func (s *Service) newAssertionCertificate() (string, vault.Secret, error) {
	return clientassert.NewCertificate("VERNIMP connection assertion", s.Clock.Now())
}

func (s *Service) createFixedConnection(ctx context.Context, actor string, in ConnectionProfileInput, a adapters.Adapter, spec *adapters.Connection) (store.ConnectionProfile, error) {
	var p store.ConnectionProfile
	if err := checkName(in.Name); err != nil {
		return p, err
	}
	if checkEnvironment(spec.Environment) != nil {
		return p, invalid("unsupported connection declaration")
	}
	if in.Environment != "" && in.Environment != spec.Environment {
		return p, invalid("the adapter requires a %s connection", spec.Environment)
	}
	if in.Host != "" || in.Port != 0 || len(in.Pins) != 0 || in.TrustedRootsPEM != "" || in.AllowLoopback {
		return p, invalid("this adapter declares its management hosts and uses TLS system trust")
	}
	validator, ok := a.(adapters.ConnectionValidator)
	if !ok {
		return p, invalid("the adapter has no connection validator")
	}
	config, err := validator.CheckConnection(in.Config)
	if err != nil {
		return p, invalid("%v", err)
	}
	if _, err := spec.Hosts(config); err != nil {
		return p, invalid("%v", err)
	}
	kind, err := spec.Credential(config)
	if err != nil {
		return p, invalid("%v", err)
	}
	var key resolved
	var certificate string
	if kind == adapters.CertificateAssertion {
		if !in.Token.Typed.IsZero() || in.Token.From != nil {
			return p, invalid("omit token to generate the certificate credential")
		}
		certificate, key.sealed, err = s.newAssertionCertificate()
		if err != nil {
			return p, err
		}
	} else if key, err = s.resolveConnection(ctx, a, in.Token); err != nil {
		return p, err
	} else if err := checkFixedSecret(a, config, key.value); err != nil {
		return p, err
	}
	p = store.ConnectionProfile{ID: store.NewID("con"), Name: in.Name, Adapter: in.Adapter, Environment: spec.Environment, Config: config, CredentialCertificatePEM: certificate, Status: store.StatusOK, Created: s.Clock.Now()}
	// The original address uniqueness constraint is for devices. This opaque
	// value is never resolved, displayed, or dialed; actual uniqueness is by
	// authenticated device identity on first contact.
	p.Host = p.ID
	err = s.created(ctx, actor, "connection_profile", p.ID, map[string]any{"name": p.Name, "adapter": p.Adapter, "environment": p.Environment, "credentialKind": kind}, func(tx *sql.Tx) error {
		sid, err := s.put(ctx, tx, p.ID, kind, key)
		if err != nil {
			return err
		}
		p.AuthSecretID = sid
		return store.CreateConnectionProfile(ctx, tx, p)
	})
	return p, err
}

func checkFixedSecret(a adapters.Adapter, config map[string]string, secret vault.Secret) error {
	if secret.IsZero() {
		return invalid("token is required")
	}
	if validator, ok := a.(adapters.ConnectionSecretValidator); ok {
		if err := validator.CheckConnectionSecret(config, secret); err != nil {
			return invalid("%v", err)
		}
	}
	return nil
}

// A fixed credential must never be switched through the device-token route.
func (*Service) replaceAssertionCertificate(context.Context, string, store.ConnectionProfile, string) error {
	return invalid("prepare, register and activate a replacement certificate instead")
}

func (s *Service) fixedProfile(ctx context.Context, id string, assertionOnly bool) (store.ConnectionProfile, error) {
	p, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return p, err
	}
	a, err := s.Adapters.Get(p.Adapter)
	if err != nil {
		return p, err
	}
	spec := a.Manifest().Connection
	if spec == nil {
		return p, invalid("this connection does not use a fixed-host credential")
	}
	kind, err := spec.Credential(p.Config)
	if err != nil {
		return p, invalid("%v", err)
	}
	if assertionOnly && kind != adapters.CertificateAssertion {
		return p, invalid("this connection does not use a certificate assertion")
	}
	return p, nil
}

type preparedAssertion struct{ secretID, certificate string }

func pendingAssertion(ctx context.Context, q store.Querier, id string) (preparedAssertion, error) {
	var p preparedAssertion
	err := q.QueryRowContext(ctx, `SELECT secret_id,certificate_pem FROM pending_connection_certificates WHERE connection_id=?`, id).Scan(&p.secretID, &p.certificate)
	if errors.Is(err, sql.ErrNoRows) {
		err = store.ErrNotFound
	}
	return p, err
}

func (s *Service) doPrepareConnectionCertificate(ctx context.Context, actor, id string) error {
	if _, err := s.fixedProfile(ctx, id, true); err != nil {
		return err
	}
	certificate, key, err := s.newAssertionCertificate()
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := pendingAssertion(ctx, tx, id); !errors.Is(err, store.ErrNotFound) {
			if err != nil {
				return err
			}
			return conflictf("a replacement is already prepared; activate it or discard it first")
		}
		sid, err := s.Keys.Put(ctx, tx, id, adapters.CertificateAssertion, key)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pending_connection_certificates(connection_id,secret_id,certificate_pem) VALUES(?,?,?)`, id, sid, certificate); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "connection_profile.credential_prepared", ObjectType: "connection_profile", ObjectID: id})
	})
}

// ConnectionPreparedCertificate reads only the staged public certificate.
func (s *Service) ConnectionPreparedCertificate(ctx context.Context, id string) (string, error) {
	p, err := pendingAssertion(ctx, s.DB.SQL(), id)
	return p.certificate, err
}

func clearPendingAssertion(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM pending_connection_certificates WHERE connection_id=?`, id)
	return err
}

func destroyAssertion(ctx context.Context, tx *sql.Tx, id, secretID string) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id=? AND object_id=? AND purpose=?`, secretID, id, adapters.CertificateAssertion)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("could not remove the retired connection key from the vault")
	}
	return nil
}

func (s *Service) doDiscardConnectionCertificate(ctx context.Context, actor, id string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		pending, err := pendingAssertion(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := clearPendingAssertion(ctx, tx, id); err != nil {
			return err
		}
		if err := destroyAssertion(ctx, tx, id, pending.secretID); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "connection_profile.credential_discarded", ObjectType: "connection_profile", ObjectID: id})
	})
}

func (s *Service) testConnection(ctx context.Context, actor, id string) error {
	p, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return err
	}
	a, err := s.Adapters.Get(p.Adapter)
	if err != nil {
		return err
	}
	m := a.Manifest()
	if m.Capabilities.InProcess || m.Capabilities.AsyncExternalActor {
		return invalid("choose a connection that VERNIMP contacts directly")
	}
	release, ok := s.Engine.TryReadLock(deploy.LockKey(p))
	if !ok {
		return conflictf("wait until the current operation on this connection finishes")
	}
	defer release()
	if m.Connection != nil {
		return s.doVerifyConnectionCertificate(ctx, actor, id, false)
	}
	// Nothing calls a system with a credential it rejected. This test is the one
	// exception: an administrator asks for it, and it sends the credential once.
	// The connection stays rejected until the system has accepted it.
	rejected, sent := p.Status == store.StatusCredentialRejected, p
	if rejected {
		sent.Status, sent.StatusDetail = store.StatusOK, ""
	}
	event := audit.Event{Actor: actor, Action: "connection_profile.credential_tested", ObjectType: "connection_profile", ObjectID: id}
	intent := event
	intent.Action += ".intent"
	if err := s.Audit.Append(ctx, intent); err != nil {
		return err
	}
	// Recheck after taking the device lock. Never report success for a
	// credential or trust configuration changed during the read.
	check := func(firstContact bool) error {
		current, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
		if err != nil {
			return err
		}
		if firstContact && p.DeviceIdentity == "" {
			current.DeviceIdentity = ""
		}
		if !reflect.DeepEqual(current, p) {
			return conflictf("the connection changed during the test. Review it again")
		}
		return nil
	}
	if err = check(false); err == nil {
		err = s.Deployer.CheckDeviceCredential(ctx, sent)
		if err == nil {
			err = check(true)
		}
	}
	if err == nil && rejected {
		return s.acceptCredential(ctx, event, p)
	}
	if err != nil {
		event.Outcome = audit.OutcomeFailed
		event.Detail = map[string]any{"causeCode": cause.Of(err).Code}
	}
	if auditErr := s.Audit.Append(ctx, event); auditErr != nil {
		return auditErr
	}
	return err
}

// acceptCredential puts a rejected connection back into use after the system
// accepted the same stored credential. Stopped deliveries stay stopped: they are
// offered for a retry like after a replacement.
func (s *Service) acceptCredential(ctx context.Context, event audit.Event, tested store.ConnectionProfile) error {
	event.Detail = map[string]any{"wasRejected": true}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.GetConnectionProfile(ctx, tx, tested.ID)
		if err != nil {
			return err
		}
		if current.AuthSecretID != tested.AuthSecretID || current.Status != tested.Status {
			return conflictf("the connection changed during the test. Review it again")
		}
		if err := store.SetConnectionStatus(ctx, tx, tested.ID, store.StatusOK, ""); err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "connection_profile", tested.ID, store.StatusCredentialRejected); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, event)
	})
}

func (s *Service) doVerifyConnectionCertificate(ctx context.Context, actor, id string, activate bool) error {
	active, err := s.fixedProfile(ctx, id, activate)
	if err != nil {
		return err
	}
	candidate := active
	action := "connection_profile.credential_tested"
	if activate {
		pending, err := pendingAssertion(ctx, s.DB.SQL(), id)
		if err != nil {
			return err
		}
		candidate.AuthSecretID, candidate.CredentialCertificatePEM = pending.secretID, pending.certificate
		action = "connection_profile.credential_activated"
		scope, err := s.connectionChangeScope(ctx, s.DB.SQL(), approval.ActionCredentialReplace, active)
		if err != nil {
			return err
		}
		need, err := s.Approvals.Need(ctx, s.DB.SQL(), scope)
		if err != nil {
			return err
		}
		if !need.Covered() {
			return &approval.RequiredError{Scope: scope, Need: need}
		}
	}
	if err := s.Audit.Append(ctx, audit.Event{Actor: actor, Action: action + ".intent", ObjectType: "connection_profile", ObjectID: id}); err != nil {
		return err
	}
	identity, err := s.Deployer.CheckFixedCredential(ctx, candidate)
	if err != nil {
		if auditErr := s.Audit.Append(ctx, audit.Event{Actor: actor, Action: action, ObjectType: "connection_profile", ObjectID: id, Outcome: audit.OutcomeFailed, Detail: map[string]any{"causeCode": cause.Of(err).Code}}); auditErr != nil {
			return auditErr
		}
		return err
	}
	return s.changed(ctx, actor, "connection_profile", id, action, func(tx *sql.Tx) error {
		current, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.AuthSecretID != active.AuthSecretID || (current.DeviceIdentity != "" && current.DeviceIdentity != identity) {
			return conflictf("the active credential or recorded identity changed while the test ran")
		}
		if current.DeviceIdentity == "" {
			if err := store.RecordDeviceIdentity(ctx, tx, id, identity); err != nil {
				return err
			}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "connection_profile.device_identified", ObjectType: "connection_profile", ObjectID: id, Detail: map[string]any{"device": identity}}); err != nil {
				return err
			}
		}
		if activate {
			pending, err := pendingAssertion(ctx, tx, id)
			if err != nil || pending.secretID != candidate.AuthSecretID {
				return conflictf("the prepared credential changed while the test ran")
			}
			scope, err := s.connectionChangeScope(ctx, tx, approval.ActionCredentialReplace, current)
			if err != nil {
				return err
			}
			if _, err := s.Approvals.Admit(ctx, tx, scope, actor, id); err != nil {
				return err
			}
			if err := store.SetConnectionCertificate(ctx, tx, id, candidate.AuthSecretID, candidate.CredentialCertificatePEM); err != nil {
				return err
			}
			if err := clearPendingAssertion(ctx, tx, id); err != nil {
				return err
			}
			if err := destroyAssertion(ctx, tx, id, active.AuthSecretID); err != nil {
				return err
			}
			if err := s.Audit.CloseAlert(ctx, tx, "connection_profile", id, connectionCertificateExpiry); err != nil {
				return err
			}
		} else if err := store.SetConnectionStatus(ctx, tx, id, store.StatusOK, ""); err != nil {
			return err
		}
		for _, condition := range []string{store.StatusCredentialRejected, cause.CertificateRegistrationUnconfirmed, deploy.ConditionDeviceIdentity, backup.ConditionNotContacted} {
			if err := s.Audit.CloseAlert(ctx, tx, "connection_profile", id, condition); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) doConnectionInventory(ctx context.Context, actor, id string) (adapters.Inventory, error) {
	p, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return adapters.Inventory{}, err
	}
	a, err := s.Adapters.Get(p.Adapter)
	if err != nil {
		return adapters.Inventory{}, err
	}
	m := a.Manifest()
	if m.Capabilities.AsyncExternalActor {
		return adapters.Inventory{}, invalid("use the enrolled host's inspection action to read its inventory")
	}
	release, ok := s.Engine.TryReadLock(deploy.LockKey(p))
	if !ok {
		return adapters.Inventory{}, conflictf("the connection is busy; try inventory again after its current operation")
	}
	defer release()
	productionDevice := p.Environment == "production" && m.Connection == nil && !m.Capabilities.InProcess
	if productionDevice {
		if err := s.Audit.Append(ctx, audit.Event{Actor: actor, Action: "connection_profile.inventory_read.intent", ObjectType: "connection_profile", ObjectID: id}); err != nil {
			return adapters.Inventory{}, err
		}
	}
	out, callErr := s.Deployer.Inventory(ctx, id)
	if p.Environment == "production" && m.Connection != nil {
		if err := s.Deployer.RecordFixedInventory(ctx, actor, id, out, callErr); err != nil {
			return adapters.Inventory{}, err
		}
	} else if productionDevice {
		event := audit.Event{Actor: actor, Action: "connection_profile.inventory_read", ObjectType: "connection_profile", ObjectID: id,
			Outcome: audit.OutcomeOK, Detail: map[string]any{"objects": len(out.Objects), "bindings": len(out.Bindings)}}
		if callErr != nil {
			event.Outcome = audit.OutcomeFailed
			event.Detail["causeCode"] = cause.Of(callErr).Code
		}
		if err := s.Audit.Append(ctx, event); err != nil {
			return adapters.Inventory{}, err
		}
	}
	return out, callErr
}

// CheckConnectionCertificateExpiry opens or closes the local expiry alert. It
// reads public certificates only, even on an unused or rejected profile.
func (s *Service) CheckConnectionCertificateExpiry(ctx context.Context) error {
	profiles, err := store.ListConnectionProfiles(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	for _, p := range profiles {
		if p.CredentialCertificatePEM == "" {
			continue
		}
		var message, previous string
		certs, err := pki.ParseCertificatesPEM([]byte(p.CredentialCertificatePEM))
		if err != nil || len(certs) != 1 {
			message = "The public connection credential certificate cannot be read; replace it and register the replacement."
		} else if !certs[0].NotAfter.After(now.AddDate(0, 0, 30)) {
			message = "The connection credential expires on " + certs[0].NotAfter.UTC().Format("2 Jan 2006") + "; prepare a replacement, register its public certificate, and activate it before removing the previous credential in the tenant."
		}
		err = s.DB.SQL().QueryRowContext(ctx, `SELECT message FROM alerts WHERE object_type='connection_profile'
			AND object_id=? AND condition=? AND state='open'`, p.ID, connectionCertificateExpiry).Scan(&previous)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return errors.New("could not read connection certificate expiry alert")
		}
		if previous == message {
			continue
		}
		if message != "" {
			err = s.Audit.RaiseAlert(ctx, s.DB.SQL(), "connection_profile", p.ID, connectionCertificateExpiry, message)
		} else {
			err = s.Audit.CloseAlert(ctx, s.DB.SQL(), "connection_profile", p.ID, connectionCertificateExpiry)
		}
		if err != nil {
			return errors.New("could not update connection certificate expiry alert")
		}
	}
	return nil
}
