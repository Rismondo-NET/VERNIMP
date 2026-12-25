package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"net"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// FixedTestNetwork is passed only by app's opt-in test seam. It is not a
// profile option and never relaxes TLS name or trust checks.
type FixedTestNetwork struct {
	Origins   map[string]string
	Roots     *x509.CertPool
	Endpoints map[string]string // published hostname -> loopback host:port
}

func (d *Deployer) fixedTarget(ctx context.Context, p store.ConnectionProfile, spec *adapters.Connection) (adapters.Target, error) {
	if p.Environment != spec.Environment || p.AllowLoopback {
		return adapters.Target{}, remote.Errorf(remote.Terminal, "the fixed-host connection declaration does not match the saved profile")
	}
	hosts, err := spec.Hosts(p.Config)
	if err != nil {
		return adapters.Target{}, remote.New(remote.Terminal, "invalid fixed-host profile", err)
	}
	kind, err := spec.Credential(p.Config)
	if err != nil {
		return adapters.Target{}, remote.New(remote.Terminal, "invalid fixed-host credential declaration", err)
	}
	key, err := d.Keys.Credential(ctx, d.DB.SQL(), p.AuthSecretID, p.ID, kind)
	if _, ok := remote.As(err); ok {
		return adapters.Target{}, err // a secret store says itself what is wrong
	}
	if err != nil {
		return adapters.Target{}, remote.Errorf(remote.Terminal, "the connection credential could not be opened from the vault")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: d.Clock.Now}
	t := adapters.Target{ProfileID: p.ID, ConnectionID: p.ID, Config: p.Config, PublicCertificatePEM: p.CredentialCertificatePEM, Now: d.Clock.Now, Sleep: d.Clock.Sleep}
	switch kind {
	case adapters.CertificateAssertion:
		t.AssertionKey = key
	case adapters.SuppliedSecret:
		t.Token = key
	}
	if d.FixedTests != nil {
		if d.FixedTests.Roots == nil || len(d.FixedTests.Origins) == 0 {
			return adapters.Target{}, remote.Errorf(remote.Terminal, "the loopback double has no explicit TLS roots or origins")
		}
		tlsCfg.RootCAs = d.FixedTests.Roots
		t.FixedBaseURLs = d.FixedTests.Origins
	}
	t.HTTP = d.Guard.Client(netguard.Policy{Hosts: hosts, PublicOnly: true}, netguard.Options{TLS: tlsCfg, Timeout: 15 * time.Second, DisableKeepAlives: true})
	return t, nil
}

func fixedHosts(p store.ConnectionProfile, spec *adapters.Connection) ([]string, error) {
	hosts, err := spec.Hosts(p.Config)
	if err != nil {
		return nil, remote.New(remote.Terminal, "invalid fixed-host profile", err)
	}
	for i, host := range hosts {
		hosts[i] = net.JoinHostPort(host, "443")
	}
	return hosts, nil
}

func publicDNSResolver(servers []string, guard *netguard.Guard) netguard.Resolver {
	return dnscheck.PublicView{Resolver: &dnscheck.Resolver{Guard: guard, Recursive: servers}}
}

const fixedCredentialAttention = cause.CertificateRegistrationUnconfirmed

// CheckFixedCredential returns the authenticated identity without changing the
// profile or reading/writing any of its applications. Do not reuse a token.
func (d *Deployer) CheckFixedCredential(ctx context.Context, p store.ConnectionProfile) (string, error) {
	a, err := d.Adapters.Get(p.Adapter)
	if err != nil {
		return "", err
	}
	spec := a.Manifest().Connection
	if spec == nil {
		return "", remote.Errorf(remote.Terminal, "this connection has no fixed credential to test")
	}
	if err := d.fixedPause(ctx, p, spec); err != nil {
		return "", err
	}
	t, err := d.fixedTarget(ctx, p, spec)
	if err != nil {
		return "", err
	}
	t.ProfileID = "" // bypass and do not populate the active-token cache
	said, err := a.Identity(ctx, t)
	if e, ok := remote.As(err); ok && e.Kind == remote.RateLimited {
		if x := d.Pauses.PauseHost(ctx, e.Host, d.Clock.Now().Add(max(e.RetryAfter, time.Minute)), e.Error()); x != nil {
			return "", x
		}
	}
	if err != nil {
		return "", err
	}
	identity := p.Adapter + ":" + said
	if p.DeviceIdentity != "" && identity != p.DeviceIdentity {
		return "", cause.With(remote.Errorf(remote.Conflict, "the authenticated identity differs from the saved connection"), cause.DeviceIdentityChanged, nil)
	}
	return identity, nil
}

func (d *Deployer) fixedPause(ctx context.Context, p store.ConnectionProfile, spec *adapters.Connection) error {
	hosts, err := fixedHosts(p, spec)
	if err != nil {
		return err
	}
	for _, host := range hosts {
		until, err := d.Pauses.PausedUntil(ctx, host)
		if err != nil {
			return err
		}
		if until.After(d.Clock.Now()) {
			return cause.With(remote.Errorf(remote.RateLimited, "the target asked us to wait until %s", until.UTC().Format(time.RFC3339)), cause.DeviceRateLimited, map[string]any{"endpoint": host, "retryAt": until})
		}
	}
	return nil
}

// fixedRegistrationWait uses the active certificate's generation time. A
// restart or later delivery must not restart the registration window. The
// explicit credential test does not enter this automatic wait path.
func (d *Deployer) fixedRegistrationWait(ctx context.Context, p store.ConnectionProfile, err error, scheduled bool) error {
	why := cause.Of(err)
	if why.Code != cause.CertificateRegistrationPending {
		return err
	}
	certs, parseErr := pki.ParseCertificatesPEM([]byte(p.CredentialCertificatePEM))
	if parseErr != nil || len(certs) != 1 {
		return err
	}
	created := certs[0].NotBefore.Add(time.Minute) // generation backdates by one minute
	now := d.Clock.Now()
	deadline := created.Add(15 * time.Minute)
	why.Evidence["registrationDeadline"] = deadline.UTC().Format(time.RFC3339)
	if now.Before(deadline) {
		wait := 5 * time.Second
		elapsed := now.Sub(created)
		for elapsed >= wait && wait < 2*time.Minute {
			elapsed -= wait
			wait *= 2
		}
		wait = min(wait, 2*time.Minute, deadline.Sub(now))
		why.Evidence["retryAt"] = now.Add(wait).UTC().Format(time.RFC3339)
		if scheduled {
			return cause.With(&engine.Wait{After: wait, Reason: err.Error() + "; " + cause.Sentence(why, false), Free: true}, why.Code, why.Evidence)
		}
		return cause.With(err, why.Code, why.Evidence)
	}
	msg := cause.Sentence(cause.Cause{Code: cause.CertificateRegistrationUnconfirmed}, false)
	if dbErr := d.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, dbErr := tx.ExecContext(ctx, `UPDATE connection_profiles SET status=?,status_detail=? WHERE id=? AND auth_secret_id=? AND status='ok'`, store.StatusCredentialRejected, fixedCredentialAttention, p.ID, p.AuthSecretID)
		if dbErr != nil {
			return dbErr
		}
		n, dbErr := res.RowsAffected()
		if dbErr != nil || n == 0 {
			return dbErr
		}
		return d.Audit.RaiseAlert(ctx, tx, "connection_profile", p.ID, fixedCredentialAttention, msg)
	}); dbErr != nil {
		return dbErr
	}
	if scheduled {
		return &engine.Parked{Reason: msg, Code: cause.CertificateRegistrationUnconfirmed, Evidence: why.Evidence}
	}
	return cause.With(err, cause.CertificateRegistrationUnconfirmed, why.Evidence)
}

func fixedAttention(p store.ConnectionProfile, spec *adapters.Connection) *engine.Parked {
	if p.Status != store.StatusCredentialRejected {
		return nil
	}
	code := "application_token_client_unavailable"
	if p.StatusDetail == fixedCredentialAttention {
		code = cause.CertificateRegistrationUnconfirmed
	} else if spec.RejectedCredentialCause != "" {
		code = spec.RejectedCredentialCause
	}
	return &engine.Parked{Reason: cause.Sentence(cause.Cause{Code: code}, false), Code: code}
}

// RecordFixedInventory audits counts, not the applications' configuration.
func (d *Deployer) RecordFixedInventory(ctx context.Context, actor, id string, inventory adapters.Inventory, callErr error) error {
	read := 0
	for _, place := range inventory.Places {
		if place.Cause == nil {
			read++
		}
	}
	detail := map[string]any{"read": read, "unreadable": len(inventory.Places) - read}
	outcome := audit.OutcomeOK
	if callErr != nil {
		detail["causeCode"] = cause.Of(callErr).Code
		outcome = audit.OutcomeFailed
	}
	return d.Audit.Append(ctx, audit.Event{Actor: actor, Action: "connection_profile.inventory_read", ObjectType: "connection_profile", ObjectID: id, Detail: detail, Outcome: outcome})
}

// Inventory reads a connection without a certificate or pairing. In a partial
// result, each unreadable binding carries its own reason.
func (d *Deployer) Inventory(ctx context.Context, id string) (adapters.Inventory, error) {
	var out adapters.Inventory
	err := d.reading(ctx, id, func(a adapters.Adapter, t adapters.Target) error {
		var err error
		out, err = a.Inventory(ctx, t)
		return err
	})
	return out, err
}

// reading runs one read of a connection outside a job, with the pauses and the
// refused credentials that jobs keep to.
func (d *Deployer) reading(ctx context.Context, id string, read func(adapters.Adapter, adapters.Target) error) error {
	ctx = remote.TrackCredentials(ctx)
	p, err := store.GetConnectionProfile(ctx, d.DB.SQL(), id)
	if err != nil {
		return err
	}
	a, err := d.Adapters.Get(p.Adapter)
	if err != nil {
		return err
	}
	m := a.Manifest()
	spec := m.Connection
	if spec != nil {
		if parked := fixedAttention(p, spec); parked != nil {
			return cause.With(remote.Errorf(remote.Terminal, "%s", parked.Reason), parked.Code, parked.Evidence)
		}
		if err := d.fixedPause(ctx, p, spec); err != nil {
			return err
		}
	} else if !m.Capabilities.InProcess {
		if p.Status == store.StatusCredentialRejected {
			return cause.With(remote.Errorf(remote.Terminal, "replace the refused credential before reading this device"), cause.CredentialRejected, nil)
		}
		host := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
		until, err := d.Pauses.PausedUntil(ctx, host)
		if err != nil {
			return err
		}
		if until.After(d.Clock.Now()) {
			return cause.With(remote.Errorf(remote.RateLimited, "the device asked us to wait before reading inventory"), cause.DeviceRateLimited, map[string]any{"endpoint": host, "retryAt": until})
		}
	}
	t, err := d.target(ctx, id)
	if err == nil {
		err = read(a, t)
	}
	if e, ok := remote.As(err); ok {
		switch e.Kind {
		case remote.Unauthorized:
			if e.Subject == "" {
				e.Subject = p.AuthSecretID
			}
			if x := d.reject(ctx, id, e); x != nil {
				return x
			}
		case remote.RateLimited:
			if x := d.Pauses.PauseHost(ctx, e.Host, d.Clock.Now().Add(max(e.RetryAfter, time.Minute)), e.Error()); x != nil {
				return x
			}
		}
	}
	if spec == nil {
		return err
	}
	return d.fixedRegistrationWait(ctx, p, err, false)
}
