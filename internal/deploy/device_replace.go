package deploy

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// NewDevice is what answered as the replacement of a recorded device.
type NewDevice struct {
	Identity string           // as the device reports it
	Key      string           // SHA-256 of the public key it answered with
	Shown    string           // SHA-256 of the certificate with that key, as devices show it
	Missing  map[string]error // by binding: the places that the device does not have
}

// ReadNewDevice reads the device that conn describes, with a credential that is
// not stored yet and nothing but the trust in conn. It changes nothing, here or
// there, and never sends the stored credential.
func (d *Deployer) ReadNewDevice(ctx context.Context, conn store.ConnectionProfile, token vault.Secret) (NewDevice, error) {
	out := NewDevice{Missing: map[string]error{}}
	host := net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port))
	until, err := d.Pauses.PausedUntil(ctx, host)
	if err != nil {
		return out, err
	}
	if until.After(d.Clock.Now()) {
		return out, causes.With(remote.Errorf(remote.RateLimited, "the device asked us to wait before testing"), causes.DeviceRateLimited, map[string]any{"endpoint": host, "retryAt": until})
	}
	a, err := d.Adapters.Get(conn.Adapter)
	if err != nil {
		return out, err
	}
	tlsCfg, err := netguard.DeviceTLS(conn.Host, conn.Pins, conn.TrustedRootsPEM, d.Clock.Now)
	if err != nil {
		return out, err
	}
	// Every call opens its own connection. All of them have to end at one key.
	var mu sync.Mutex
	untrusted := false
	verify := tlsCfg.VerifyConnection
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		err := verify(cs)
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			key := pki.SPKIFingerprint(cs.PeerCertificates[0])
			if out.Key == "" {
				out.Key, out.Shown = key, pki.Fingerprint(cs.PeerCertificates[0])
			}
			if key != out.Key {
				err = netguard.ErrUntrusted
			}
		}
		untrusted = untrusted || err != nil
		return err
	}
	// The trust comes first, whatever an adapter made of a failed handshake.
	verdict := func(err error) error {
		mu.Lock()
		defer mu.Unlock()
		if untrusted {
			return netguard.ErrUntrusted
		}
		if e, ok := remote.As(err); ok && e.Kind == remote.RateLimited {
			until := d.Clock.Now().Add(max(e.RetryAfter, time.Minute))
			if x := d.Pauses.PauseHost(ctx, host, until, e.Error()); x != nil {
				return x
			}
			return causes.With(err, causes.DeviceRateLimited, map[string]any{"endpoint": host, "retryAt": until})
		}
		return err
	}
	t := d.deviceTargetOver(conn, token, tlsCfg)
	if out.Identity, err = a.Identity(ctx, t); err != nil {
		return out, verdict(err)
	}
	if out.Identity == "" {
		return out, remote.Errorf(remote.Terminal, "the device did not report an identity")
	}
	bindings, err := store.ListConnectionBindings(ctx, d.DB.SQL(), conn.ID)
	if err != nil {
		return out, err
	}
	for _, b := range bindings {
		missing, err := d.missingPlace(ctx, a, t, b)
		if err := verdict(err); err != nil {
			return out, err
		}
		if missing != nil {
			out.Missing[b.ID] = missing
		}
	}
	return out, nil
}

// missingPlace plans one place without writing. A device that refuses the plan
// for another reason still has the place, and its delivery says why. A failure
// that may pass ends the check.
func (d *Deployer) missingPlace(ctx context.Context, a adapters.Adapter, t adapters.Target, b store.Binding) (missing, err error) {
	q := d.DB.SQL()
	var s subject
	if s.ver, err = store.LatestVersion(ctx, q, b.CertificateID); errors.Is(err, store.ErrNotFound) {
		return nil, nil // nothing was issued that could be delivered
	} else if err != nil {
		return nil, err
	}
	if s.cert, err = store.GetCertificate(ctx, q, b.CertificateID); err != nil {
		return nil, err
	}
	if s.ca, err = store.GetCAProfile(ctx, q, s.ver.IssuedBy(s.cert)); err != nil {
		return nil, err
	}
	req, err := s.request()
	if err != nil {
		return nil, err
	}
	if req.Supersedes, err = d.supersedes(ctx, s.ver); err != nil {
		return nil, err
	}
	place := adapters.Binding{Kind: b.Kind, Params: b.Params}
	plan, err := a.Plan(ctx, t, req, []adapters.Binding{place})
	if err == nil {
		err = plan.Held[place.Key()]
	}
	if e, ok := remote.As(err); ok && e.Missing {
		return err, nil
	} else if ok && (e.Kind == remote.Terminal || e.Kind == remote.Conflict) {
		return nil, nil
	}
	return nil, err
}

// EndDeviceDeliveries ends what a replaced device leaves behind: no delivery to
// it can be retried or rolled back on the new one, and its alerts are settled.
func (d *Deployer) EndDeviceDeliveries(ctx context.Context, tx *sql.Tx, connectionID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT d.consumer_id,d.certificate_id FROM deployments d JOIN consumers c ON c.id=d.consumer_id
		WHERE c.connection_profile_id=?`, connectionID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var pairs []takeoverAlert
	for rows.Next() {
		var a takeoverAlert
		if err := rows.Scan(&a.key.consumer, &a.key.certificate); err != nil {
			return err
		}
		pairs = append(pairs, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := store.EndDeviceDeliveries(ctx, tx, connectionID, d.Clock.Now()); err != nil {
		return err
	}
	return d.finishDeliveryAlerts(ctx, tx, pairs, store.Deployment{}, "")
}
