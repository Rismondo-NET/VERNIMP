package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DeviceReplacement is the new device of a connection. Recorded, Address, Device
// and Key are what the check showed and the person confirmed. Without Device and
// Key it is only checked.
type DeviceReplacement struct {
	Host            string
	Port            int
	Pins            []string
	TrustedRootsPEM string
	Device, Key     string
	// The device that it replaces, and where that was reached.
	Recorded, Address string
}

// ReplacementDevice compares the recorded device with the one that answered.
// Roots are the fingerprints of the CA certificates it is trusted by; without
// one only Key is trusted.
type ReplacementDevice struct {
	Recorded, Address string
	Device, Key       string
	Certificate       string // the fingerprint to compare with the device itself
	Roots             []string
	Places            []ReplacementPlace
	Connected         bool
}

// ReplacementPlace is a place of the connection. Problem says why the new device
// cannot get its certificate there. Held places wait for a person, as before.
type ReplacementPlace struct {
	Binding store.Binding
	Problem error
	Held    bool
}

// ReplaceDevice connects a new device in place of the recorded one: the same
// systems, places, certificates and history. Its credential, identity, key and
// address are stored in one transaction, and only for the device and key that
// the administrator saw and named in an approval. The recorded device itself is
// recognised by its identity: it only gets its new address, credential and key.
func (a Acting) ReplaceDevice(ctx context.Context, id string, in DeviceReplacement, given Credential) (ReplacementDevice, error) {
	var out ReplacementDevice
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	if approval.IsMCP(ctx) {
		return out, invalid("replace a device in the console")
	}
	s, actor := a.s, a.who.ID
	db := s.DB.SQL()
	if err := requireGlobalAdministrator(ctx, db, actor); err != nil {
		return out, err
	}
	p, err := store.GetConnectionProfile(ctx, db, id)
	if err != nil {
		return out, err
	}
	adapter, err := s.Adapters.Get(p.Adapter)
	if err != nil {
		return out, err
	}
	m := adapter.Manifest()
	if p.DeviceIdentity == "" || m.Connection != nil || m.Capabilities.AsyncExternalActor || m.Capabilities.InProcess {
		return out, invalid("choose a device that has already reported its identity")
	}
	if !validHostName(in.Host) || in.Port < 1 || in.Port > 65535 || given.Typed.IsZero() && given.From == nil {
		return out, invalid("enter the address and the API token of the new device")
	}
	if len(in.Pins) > maxPins {
		return out, invalid("at most %d pins are accepted", maxPins)
	}
	if err := errors.Join(checkPEM("trusted_roots_pem", in.TrustedRootsPEM), checkDeviceTrust(m, in.Pins, in.TrustedRootsPEM)); err != nil {
		return out, err
	}
	out.Recorded, out.Address = strings.TrimPrefix(p.DeviceIdentity, p.Adapter+":"), net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	confirmed := in.Device != "" || in.Key != ""
	if confirmed && (in.Recorded != out.Recorded || in.Address != out.Address) {
		return out, conflictf("the connection changed after your check. It now uses %s at %s. Nothing was stored. Check the device again", out.Recorded, out.Address)
	}
	next := p
	next.Host, next.Port, next.Pins, next.TrustedRootsPEM = normalHost(in.Host), in.Port, in.Pins, in.TrustedRootsPEM
	if len(in.Pins) == 0 {
		if next.TrustedRootsPEM, out.Roots, err = namedRoots(in.TrustedRootsPEM); err != nil {
			return out, err
		}
	}
	release, ok := s.Engine.TryReadLock(store.DeviceLockKey(p))
	if !ok {
		return out, conflictf("this connection is busy. Wait until its current check or delivery finishes")
	}
	defer release()
	if err := connectionIdle(ctx, db, p); err != nil {
		return out, err
	}
	answers, err := s.Environments.ResolveDevice(ctx, s.Guard, p.Environment, next.Host, p.AllowLoopback)
	if err != nil {
		return out, err
	}
	if err := s.checkOneProfilePerDevice(ctx, id, p.Adapter, next.Host, next.Port); err != nil {
		return out, err
	}

	token, err := s.resolveConnection(ctx, adapter, given)
	if err != nil {
		return out, err
	}
	event := audit.Event{Actor: actor, Action: "connection_profile.replacement_check", ObjectType: "connection_profile", ObjectID: id,
		Detail: map[string]any{"host": next.Host, "port": next.Port}}
	intent := event
	intent.Action += ".intent"
	if err := s.Audit.Append(ctx, intent); err != nil {
		return out, err
	}
	found, err := s.Deployer.ReadNewDevice(ctx, next, token.value)
	if err != nil {
		event.Outcome = audit.OutcomeFailed
	} else {
		event.Detail["device"], event.Detail["key"] = found.Identity, found.Key
	}
	if e := s.Audit.Append(ctx, event); e != nil {
		return out, e
	}
	if err != nil {
		return out, replacementUnread(err)
	}
	if len(in.Pins) > 0 { // what is stored is the key that the approval names
		next.Pins, next.TrustedRootsPEM = []string{found.Key}, ""
	}
	next.DeviceIdentity = p.Adapter + ":" + found.Identity
	out.Device, out.Key, out.Certificate = found.Identity, found.Key, found.Shown
	same := next.DeviceIdentity == p.DeviceIdentity
	if same {
		if next.Host == p.Host && next.Port == p.Port {
			return out, conflictf("%s is already connected at this address. To enter a new token for it, choose Replace credential", found.Identity)
		}
		found.Missing = nil // nothing is delivered anew
	}
	if out.Places, err = replacementPlaces(ctx, db, id, found); err != nil {
		return out, err
	}
	if other, err := store.ConnectionProfileByIdentity(ctx, db, next.DeviceIdentity); err == nil && other.ID != id {
		return out, conflictf("connection %s already uses the device %s", other.Name, found.Identity)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	if !confirmed {
		return out, nil
	}
	if in.Device != found.Identity || in.Key != found.Key {
		return out, conflictf("another device or key answered than the one you confirmed. Nothing was stored. Check the new device again")
	}
	scope, err := s.deviceReplaceScope(ctx, db, p, found.Identity, found.Key, out.Roots)
	if err != nil {
		return out, err
	}
	need, err := s.Approvals.Need(ctx, db, scope)
	if err != nil {
		return out, err
	}
	if !need.Covered() {
		return out, &approval.RequiredError{Scope: scope, Need: need}
	}
	// The claim of the recorded device stays with the tenant.
	if err := s.Deployer.ClaimIdentity(ctx, p.Adapter, found.Identity); err != nil {
		return out, conflictf("%s", messageOf(err))
	}
	err = s.changed(ctx, actor, "connection_profile", id, "connection_profile.credential_replaced", func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, actor); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := connectionIdle(ctx, tx, p); err != nil {
			return err
		}
		now, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, p) {
			return conflictf("the connection changed during the check. Review it again")
		}
		if err := s.Environments.CheckDevice(ctx, &netguard.Guard{Resolver: checkedAnswer(answers)}, p.Environment, next.Host, p.AllowLoopback); err != nil {
			return err
		}
		current, err := s.deviceReplaceScope(ctx, tx, now, found.Identity, found.Key, out.Roots)
		if err != nil {
			return err
		}
		_, err = s.Approvals.Admit(ctx, tx, current, actor, id)
		if err != nil {
			return err
		}
		secret, err := s.put(ctx, tx, id, keystore.PurposeDeviceToken, token)
		if err != nil {
			return err
		}
		if err := store.SetConnectionCredential(ctx, tx, id, secret); err != nil {
			return err
		}
		if err := s.Keys.DropSuperseded(ctx, tx, id, keystore.PurposeDeviceToken, secret, now.AuthSecretID); err != nil {
			return err
		}
		if err := store.SetConnectionDevice(ctx, tx, next); err != nil {
			return err
		}
		action, missing := "connection_profile.address_changed", []string{}
		if !same {
			action = store.DeviceReplacedEvent
			if err := s.endOldDevice(ctx, tx, actor, current); err != nil {
				return err
			}
			if missing, err = s.requestReplacementDeliveries(ctx, tx, actor, id, found); err != nil {
				return err
			}
		}
		if err := s.Audit.CloseAlert(ctx, tx, "connection_profile", id, deploy.ConditionDeviceIdentity); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "connection_profile", ObjectID: id,
			Detail: map[string]any{"previous": map[string]any{"device": out.Recorded, "host": p.Host, "port": p.Port, "pins": p.Pins},
				"device": found.Identity, "key": found.Key, "host": next.Host, "port": next.Port, "pins": next.Pins, "roots": append([]string{}, out.Roots...), "missingPlaces": missing}})
	})
	out.Connected = err == nil
	return out, err
}

// replacementUnread says what to correct when the new device was not read.
func replacementUnread(err error) error {
	const kept = "The connection is unchanged"
	if errors.Is(err, netguard.ErrUntrusted) {
		return conflictf("the device answered with a key or certificate that you did not trust. Read its certificate again. %s", kept)
	}
	if e, ok := remote.As(err); ok && e.Kind == remote.Unauthorized {
		return conflictf("the new device rejected this API token. %s", kept)
	}
	if why := causes.Of(err); why.Code == causes.DeviceRateLimited {
		return causes.With(conflictf("the device asked VERNIMP to wait. %s", kept), why.Code, why.Evidence)
	}
	return conflictf("the new device could not be read. Check its address, port and API token. %s", kept)
}

// namedRoots is the PEM of the CA certificates in rootsPEM, each once, and their
// fingerprints.
func namedRoots(rootsPEM string) (string, []string, error) {
	certs, err := pki.ParseCertificatesPEM([]byte(rootsPEM))
	if err != nil {
		return "", nil, err
	}
	slices.SortFunc(certs, func(a, b *x509.Certificate) int { return strings.Compare(pki.Fingerprint(a), pki.Fingerprint(b)) })
	certs = slices.CompactFunc(certs, (*x509.Certificate).Equal)
	if len(certs) > approval.MaxDeviceCAs {
		return "", nil, invalid("at most %d CA certificates are accepted", approval.MaxDeviceCAs)
	}
	var names []string
	for _, c := range certs {
		names = append(names, pki.Fingerprint(c))
	}
	return string(pki.EncodeCertificatesPEM(certs...)), names, nil
}

// deviceReplaceScope names the connection, the new device, its trust and every
// place that gets a certificate and its private key there. For the recorded
// device at a new address only production needs an approval, and a production
// certificate makes it one.
func (s *Service) deviceReplaceScope(ctx context.Context, q store.Querier, p store.ConnectionProfile, device, key string, roots []string) (approval.Scope, error) {
	sc, err := s.connectionChangeScope(ctx, q, approval.ActionDeviceReplace, p)
	if err != nil {
		return sc, err
	}
	sc.Device, sc.DeviceKey, sc.DeviceCAs, sc.RequireSingleUse = device, key, roots, p.DeviceIdentity != p.Adapter+":"+device
	bindings, err := store.ListConnectionBindings(ctx, q, p.ID)
	for _, b := range bindings {
		sc.Bindings, sc.Certificates = append(sc.Bindings, b.ID), append(sc.Certificates, b.CertificateID)
	}
	return sc, err
}

// endOldDevice ends the jobs, deliveries and unused single-use approvals of the
// device that was recorded. Standing approvals name certificates and places,
// which the administrator has just confirmed for the new one: they stay.
func (s *Service) endOldDevice(ctx context.Context, tx *sql.Tx, actor string, sc approval.Scope) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM jobs WHERE lock_key=? AND state IN (?,?)`, "connection:"+sc.Connection, engine.JobNeedsAttention, engine.JobFailed)
	if err != nil {
		return err
	}
	defer rows.Close()
	var jobs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		jobs = append(jobs, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range jobs {
		if err := s.Engine.CancelIn(ctx, tx, id, actor, "the device was replaced"); err != nil {
			return err
		}
	}
	if err := s.Deployer.EndDeviceDeliveries(ctx, tx, sc.Connection); err != nil {
		return err
	}
	old := []approval.Ref{{Type: "connection_profile", ID: sc.Connection}}
	for _, id := range sc.Consumers {
		old = append(old, approval.Ref{Type: "consumer", ID: id})
	}
	for _, id := range sc.Bindings {
		old = append(old, approval.Ref{Type: "binding", ID: id})
	}
	for _, id := range jobs {
		old = append(old, approval.Ref{Type: "job", ID: id})
	}
	return s.Approvals.EndUnused(ctx, tx, actor, old)
}

// replacementPlaces says of every place whether found has it, and whether a
// person holds it. A place that only an earlier replacement held, because that
// device did not have it, is judged anew.
func replacementPlaces(ctx context.Context, q store.Querier, connection string, found deploy.NewDevice) ([]ReplacementPlace, error) {
	bindings, err := store.ListConnectionBindings(ctx, q, connection)
	if err != nil {
		return nil, err
	}
	before, err := store.MissingOnDevice(ctx, q, connection)
	var out []ReplacementPlace
	for _, b := range bindings {
		out = append(out, ReplacementPlace{b, found.Missing[b.ID], b.FirstDelivery == store.FirstDeliveryHold && !slices.Contains(before, b.ID)})
	}
	return out, err
}

// requestReplacementDeliveries lets the scheduler deliver to the places of the
// new device, within pauses and delivery windows. What a person agreed to lose
// on the old device ends. It returns the places that are held because the device
// does not have them.
func (s *Service) requestReplacementDeliveries(ctx context.Context, tx *sql.Tx, actor, connection string, found deploy.NewDevice) ([]string, error) {
	places, err := replacementPlaces(ctx, tx, connection, found)
	if err != nil {
		return nil, err
	}
	missing := []string{}
	for _, p := range places {
		request := store.FirstDeliveryAutomatic
		if p.Held || p.Problem != nil {
			request = store.FirstDeliveryHold
		}
		if _, err := tx.ExecContext(ctx, `UPDATE bindings SET first_delivery=?,replaced='' WHERE id=?`, request, p.Binding.ID); err != nil {
			return nil, err
		}
		if p.Problem != nil && !p.Held {
			missing = append(missing, p.Binding.ID)
		}
	}
	type pair struct{ consumer, certificate string }
	granted := map[pair]bool{}
	for _, p := range places {
		b, key := p.Binding, pair{p.Binding.ConsumerID, p.Binding.CertificateID}
		if p.Held || p.Problem != nil || granted[key] {
			continue
		}
		granted[key] = true
		v, err := store.LatestVersion(ctx, tx, b.CertificateID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		cert, err := store.GetCertificate(ctx, tx, b.CertificateID)
		if err != nil {
			return nil, err
		}
		consumer, err := store.GetConsumer(ctx, tx, b.ConsumerID)
		if err != nil {
			return nil, err
		}
		sc, err := s.deliveryScope(ctx, tx, approval.ActionDeliver, cert, consumer)
		if err != nil {
			return nil, err
		}
		if sc, err = s.Approvals.ManualDeliveryScope(ctx, tx, sc, v.ID); err != nil {
			return nil, err
		}
		first, err := s.firstDeliveryScope(ctx, tx, cert, consumer)
		if err != nil {
			return nil, err
		}
		if err := s.Approvals.GrantFirstDelivery(ctx, tx, actor, "First delivery to the new device "+found.Identity, sc, first); err != nil {
			return nil, err
		}
	}
	return missing, nil
}

func messageOf(err error) string {
	if e, ok := remote.As(err); ok {
		return e.Msg
	}
	return fmt.Sprint(err)
}
