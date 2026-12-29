// Package deploy delivers one Version to one Consumer. It is the engine handler
// for deploy and rollback jobs and drives every target through the same stages
// (issued, staged, imported, bound, verified), reacting only to manifest
// capabilities.
//
// Places that do not affect the management connection are bound and verified
// first; the ones that do are changed only after that succeeded.
package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Job kinds.
const (
	Kind         = "deploy"
	KindRollback = "rollback"
)

// Job parameters.
const (
	ParamDeployment = "deployment_id"
	// ParamPlaces is the sorted, comma-separated list of binding ids a manual
	// rollback was approved for. The job restores exactly those.
	ParamPlaces        = "places"
	ParamMode          = "mode"
	ParamAtomicBinding = "atomic_binding"
	ParamAtomicApply   = "atomic_apply"
	ParamLossyRollback = "lossy_rollback_acknowledgements"
	ParamLossyActor    = "lossy_rollback_actor"
)

// ParamDeliveryTargets limits a delivery to the binding IDs admitted for it.
const ParamDeliveryTargets = "delivery_targets"

// ParamFollows names the rolled back delivery that an automatic attempt
// repeats. The plan stops when the system no longer has what was put back.
const ParamFollows = "follows"

// ModeImport delivers the certificate object and selects it nowhere.
const ModeImport = "import"

// Deployment states.
const (
	StatePending        = "pending"
	StateRunning        = "running"
	StateSucceeded      = "succeeded"
	StateFailed         = "failed"
	StateNeedsAttention = "needs_attention"
	StateRollingBack    = "rolling_back"
	StateRolledBack     = "rolled_back"
	StateSuperseded     = "superseded"
)

// Alert conditions on a consumer; each is suffixed with the certificate id.
const (
	ConditionFailed     = "deploy_failed:"
	ConditionNotServing = "not_serving:"
	ConditionChain      = "chain_problem:"
	ConditionName       = "name_mismatch:"
)

const (
	stepPlan          = "plan"
	stepStage         = "stage"
	stepImport        = "import"
	stepChain         = "chain"
	stepBind          = "bind"
	stepApply         = "apply"
	stepApplyControl  = "apply_control"
	stepVerify        = "verify"
	stepBindControl   = "bind_control"
	stepVerifyControl = "verify_control"
)

// Pauses is the part of the engine that holds back rate-limited hosts.
type Pauses interface {
	PausedUntil(ctx context.Context, host string) (time.Time, error)
	PauseHost(ctx context.Context, host string, until time.Time, reason string) error
}

// Submitter is the part of the engine that accepts jobs.
type Submitter interface {
	Submit(ctx context.Context, spec engine.JobSpec) (engine.Job, bool, error)
	SubmitTx(ctx context.Context, tx *sql.Tx, spec engine.JobSpec) (engine.Job, bool, error)
}

// Deployer is the engine handler.
type Deployer struct {
	// ClaimDevice is a narrow platform operation; never lend the platform DB
	// or its vault to a tenant. Nil only on combined installations.
	ClaimDevice  func(ctx context.Context, namespace, identity string) error
	DB           *store.DB
	Clock        clock.Clock
	Keys         *keystore.Keystore
	Guard        *netguard.Guard
	Adapters     *adapters.Registry
	Prober       *tlsprobe.Prober
	Audit        *audit.Writer
	Log          *slog.Logger
	Pauses       Pauses
	Environments authz.Environments
	// Approvals is the production gate, checked again before every step.
	Approvals *approval.Service
	// Jobs submits the rollback of a deployment that failed.
	Jobs       Submitter
	Workers    *workerchan.Channel
	FixedTests *FixedTestNetwork
	PublicDNS  []string // explicitly configured recursive resolvers for public endpoints
	// DeliveryWindow says whether the maintenance window that applies to one
	// certificate on a consumer is closed and when it opens. own is the window
	// that store.PairWindow reads. Nil means that there are no windows.
	DeliveryWindow  func(c store.Consumer, own string, at time.Time) (opens time.Time, short, closed bool)
	SelectPublicDNS func([]string) []string
	// Local is this server's own handle, given to the adapters whose manifest
	// says InProcess. It is never a network client.
	Local any
	// initReports replaces the worker channel's report history of first
	// setups (tests only).
	initReports initReportSource
}

type subject struct {
	dep      store.Deployment
	ver      store.Version
	cert     store.Certificate
	ca       store.CAProfile
	consumer store.Consumer
	conn     store.ConnectionProfile
	// places are the places this deployment changes, as recorded by its plan.
	places    []store.DeploymentBinding
	adapter   adapters.Adapter
	delivered map[string]string // immutable version IDs by binding key
}

// keyUse says that the key goes to the places of this delivery.
func (s subject) keyUse(ctx context.Context) context.Context {
	bindings := make([]string, 0, len(s.places))
	for _, p := range s.places {
		bindings = append(bindings, p.BindingID)
	}
	return keyuse.To(ctx, bindings...)
}

func (d *Deployer) load(ctx context.Context, job engine.Job) (subject, error) {
	var s subject
	var err error
	q := d.DB.SQL()
	fail := func(what string, err error) (subject, error) {
		kind := remote.Retryable
		if errors.Is(err, store.ErrNotFound) {
			kind = remote.Terminal
		}
		return s, remote.New(kind, "load "+what, err)
	}
	var version, certificate, consumer string
	if job.Kind == KindInitialize && job.SubjectType == "binding" {
		sc, err := workerchan.PinCurrentScope(job)
		if err != nil {
			return s, remote.New(remote.Terminal, "load preparation", err)
		}
		version, certificate, consumer = sc.Version, sc.Certificate, sc.Consumer
	} else {
		if s.dep, err = store.GetDeployment(ctx, q, job.Params[ParamDeployment]); err != nil {
			return fail("deployment", err)
		}
		version, certificate, consumer = s.dep.VersionID, s.dep.CertificateID, s.dep.ConsumerID
	}
	if s.ver, err = store.GetVersion(ctx, q, version); err != nil {
		return fail("version", err)
	}
	if s.cert, err = store.GetCertificate(ctx, q, certificate); err != nil {
		return fail("certificate", err)
	}
	if s.ca, err = store.GetCAProfile(ctx, q, s.ver.IssuedBy(s.cert)); err != nil {
		return fail("CA profile", err)
	}
	if s.consumer, err = store.GetConsumer(ctx, q, consumer); err != nil {
		return fail("consumer", err)
	}
	if s.conn, err = store.GetConnectionProfile(ctx, q, s.consumer.ConnectionProfileID); err != nil {
		return fail("connection profile", err)
	}
	if s.dep.ID != "" {
		if s.places, err = store.ListDeploymentBindings(ctx, q, s.dep.ID); err != nil {
			return fail("bindings", err)
		}
	}
	if s.adapter, err = d.Adapters.Get(s.consumer.Adapter); err != nil {
		return s, remote.New(remote.Terminal, "adapter", err)
	}
	if _, ok := s.adapter.(adapters.VersionedUploadAdapter); ok && len(s.places) > 0 {
		forward, err := engine.JobIn(ctx, q, s.dep.JobID)
		if err != nil {
			return fail("forward upload versions", err)
		}
		s.delivered = make(map[string]string)
		for _, p := range s.places {
			s.delivered[p.Key] = forward.Params[deliveredPrefix+p.BindingID]
		}
	}
	ApplyProbePolicy(d.Adapters, s.consumer.Adapter, s.places)
	return s, nil
}

// ApplyProbePolicy projects a freshly loaded plan onto today's manifest.
// Leave the stored plan, observations, previous selections and approvals
// intact. A historical TLS check cannot prove a read-back-only selection.
func ApplyProbePolicy(registry *adapters.Registry, adapter string, places []store.DeploymentBinding) {
	for i := range places {
		p := &places[i]
		if registry.ReadBackOnly(adapter, p.Kind, p.Params) {
			p.Endpoints = nil
			if p.State == store.BindVerified {
				p.State = store.BindBound
			}
		}
	}
}

func (s subject) request() (adapters.Request, error) {
	b, err := pki.ParseBundle([]byte(s.ver.LeafPEM + s.ver.ChainPEM))
	if err != nil {
		return adapters.Request{}, remote.New(remote.Terminal, "stored certificate", err)
	}
	// Only a computer that made the key gets a version without one: admission
	// and the agent channel both check which computer that is.
	return adapters.Request{Fingerprint: s.ver.Fingerprint, Bundle: b, Roots: issuerRoots(s.ca), LocalKey: s.ver.KeySecretID == ""}, nil
}

func selection(p store.DeploymentBinding) adapters.Binding {
	return adapters.Binding{Kind: p.Kind, Params: p.Params}
}

func selections(places []store.DeploymentBinding) []adapters.Binding {
	out := make([]adapters.Binding, len(places))
	for i, p := range places {
		out[i] = selection(p)
	}
	return out
}

// phase returns the places that do, or do not, affect the management connection.
func (s subject) phase(control bool) []store.DeploymentBinding {
	var out []store.DeploymentBinding
	for _, p := range s.places {
		if p.ControlChannel == control {
			out = append(out, p)
		}
	}
	return out
}

// changed returns the places where this deployment selected, or may have
// selected, something that was not selected there before.
func changed(places []store.DeploymentBinding, object string) []store.DeploymentBinding {
	var out []store.DeploymentBinding
	for _, p := range places {
		if p.SupersededBy == "" && p.State != store.BindPlanned && !slices.Contains(p.Previous, object) {
			out = append(out, p)
		}
	}
	return out
}

// ChangedPlaces are the places where this delivery selected, or may have
// selected, something that was not selected there before, including
// certificate store places. RestorablePlaces are those a rollback restores.
func ChangedPlaces(dep store.Deployment, places []store.DeploymentBinding) []store.DeploymentBinding {
	return changed(places, dep.ObjectName)
}

// RestorablePlaces are the places a rollback of the deployment restores: the
// changed places except certificate stores, where nothing was selected or
// replaced and the imported certificate stays as every imported object does.
func RestorablePlaces(m adapters.Manifest, dep store.Deployment, places []store.DeploymentBinding) []store.DeploymentBinding {
	return restorable(m, changed(places, dep.ObjectName))
}

// Restorable reports whether a deployment has anything a rollback could restore.
func Restorable(m adapters.Manifest, dep store.Deployment, places []store.DeploymentBinding) bool {
	return len(RestorablePlaces(m, dep, places)) > 0
}

func restorable(m adapters.Manifest, places []store.DeploymentBinding) []store.DeploymentBinding {
	return slices.DeleteFunc(places, func(p store.DeploymentBinding) bool {
		kind, _ := m.KindAt(p.Kind, p.Params)
		return kind.CertificateStore
	})
}

// PlacesParam is how a rollback job remembers which bindings it was approved for.
func PlacesParam(bindingIDs []string) string {
	ids := slices.Clone(bindingIDs)
	slices.Sort(ids)
	return strings.Join(ids, ",")
}

// Changed reports whether a deployment has anything a rollback could restore.
func Changed(dep store.Deployment, places []store.DeploymentBinding) bool {
	return len(changed(places, dep.ObjectName)) > 0
}

func (s subject) address() string { return net.JoinHostPort(s.conn.Host, strconv.Itoa(s.conn.Port)) }

func (d *Deployer) policy(conn store.ConnectionProfile) netguard.Policy {
	return d.Environments.DevicePolicy(conn.Environment, conn.AllowLoopback)
}

// target connects to the management endpoint. The connection profile is read
// again each time because the pins change during a handover.
func (d *Deployer) target(ctx context.Context, connectionID string) (adapters.Target, error) {
	conn, err := store.GetConnectionProfile(ctx, d.DB.SQL(), connectionID)
	if err != nil {
		return adapters.Target{}, remote.New(remote.Retryable, "load connection profile", err)
	}
	return d.targetForProfile(ctx, conn)
}

func (d *Deployer) targetForProfile(ctx context.Context, conn store.ConnectionProfile) (adapters.Target, error) {
	a, err := d.Adapters.Get(conn.Adapter)
	if err != nil {
		return adapters.Target{}, remote.New(remote.Terminal, "adapter", err)
	}
	if conn.Status == store.StatusCredentialRejected {
		if spec := a.Manifest().Connection; spec != nil {
			return adapters.Target{}, fixedAttention(conn, spec)
		}
		return adapters.Target{}, rejectedConnection(conn)
	}
	if a.Manifest().Capabilities.AsyncExternalActor {
		if d.Workers == nil {
			return adapters.Target{}, remote.Errorf(remote.Terminal, "the asynchronous transport is not configured")
		}
		t := adapters.Target{External: d.Workers, ConnectionID: conn.ID, Now: d.Clock.Now}
		if err := d.checkIdentity(ctx, conn, t); err != nil {
			return adapters.Target{}, err
		}
		return t, nil
	}
	if a.Manifest().Capabilities.InProcess {
		if d.Local == nil {
			return adapters.Target{}, remote.Errorf(remote.Terminal, "this server's own handle is not available to the adapter")
		}
		t := adapters.Target{External: d.Local, ConnectionID: conn.ID, Now: d.Clock.Now}
		if err := d.checkIdentity(ctx, conn, t); err != nil {
			return adapters.Target{}, err
		}
		if err := backup.MarkContacted(ctx, d.DB, d.Audit, conn.ID); err != nil {
			return adapters.Target{}, err
		}
		return t, nil
	}
	if spec := a.Manifest().Connection; spec != nil {
		t, err := d.fixedTarget(ctx, conn, spec)
		if err != nil {
			return adapters.Target{}, err
		}
		if err := d.checkIdentity(ctx, conn, t); err != nil {
			if e, ok := remote.As(err); ok && e.Kind == remote.Unauthorized {
				e.Subject = conn.AuthSecretID // never reject a concurrently activated credential
			}
			return adapters.Target{}, err
		}
		if err := backup.MarkContacted(ctx, d.DB, d.Audit, conn.ID); err != nil {
			return adapters.Target{}, err
		}
		return t, nil
	}
	token, err := d.Keys.Credential(ctx, d.DB.SQL(), conn.AuthSecretID, conn.ID, keystore.PurposeDeviceToken)
	if _, ok := remote.As(err); ok {
		return adapters.Target{}, err // a secret store says itself what is wrong
	}
	if err != nil {
		return adapters.Target{}, remote.New(remote.Terminal, "open device credential", err)
	}
	t, err := d.deviceTarget(conn, token)
	if err != nil {
		return adapters.Target{}, err
	}
	// Check identity before allowing further operations through the target.
	if err := d.checkIdentity(ctx, conn, t); err != nil {
		return adapters.Target{}, err
	}
	if err := backup.MarkContacted(ctx, d.DB, d.Audit, conn.ID); err != nil {
		return adapters.Target{}, err
	}
	return t, nil
}

func (d *Deployer) deviceTarget(conn store.ConnectionProfile, token vault.Secret) (adapters.Target, error) {
	tlsCfg, err := netguard.DeviceTLS(conn.Host, conn.Pins, conn.TrustedRootsPEM, d.Clock.Now)
	if err != nil {
		return adapters.Target{}, remote.New(remote.Terminal, "device TLS", err)
	}
	return d.deviceTargetOver(conn, token, tlsCfg), nil
}

func (d *Deployer) deviceTargetOver(conn store.ConnectionProfile, token vault.Secret, tlsCfg *tls.Config) adapters.Target {
	return adapters.Target{
		BaseURL: "https://" + net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port)),
		HTTP:    d.Guard.Client(d.policy(conn), netguard.Options{TLS: tlsCfg, DisableKeepAlives: true}),
		Token:   token,
		Now:     d.Clock.Now,
		Sleep:   d.Clock.Sleep,
	}
}

// CheckDeviceCredential stops after the normal authenticated identity read.
// Keep the credential generation that was actually sent for rejection handling.
func (d *Deployer) CheckDeviceCredential(ctx context.Context, p store.ConnectionProfile) error {
	ctx = remote.TrackCredentials(ctx)
	host := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	until, err := d.Pauses.PausedUntil(ctx, host)
	if err != nil {
		return err
	}
	if until.After(d.Clock.Now()) {
		return causes.With(remote.Errorf(remote.RateLimited, "the device asked us to wait before testing"), causes.DeviceRateLimited, map[string]any{"endpoint": host, "retryAt": until})
	}
	_, err = d.targetForProfile(ctx, p)
	if e, ok := remote.As(err); ok {
		switch e.Kind {
		case remote.Unauthorized:
			e.Subject = p.AuthSecretID
			if x := d.reject(ctx, p.ID, e); x != nil {
				return x
			}
		case remote.RateLimited:
			if x := d.Pauses.PauseHost(ctx, host, d.Clock.Now().Add(max(e.RetryAfter, time.Minute)), e.Error()); x != nil {
				return x
			}
		}
	}
	return err
}

// CheckDevicePort only reads the proposed listener. No identity is claimed,
// no alert is changed and the stored credential is never sent to a new port.
func (d *Deployer) CheckDevicePort(ctx context.Context, conn store.ConnectionProfile, token vault.Secret) (bool, error) {
	a, err := d.Adapters.Get(conn.Adapter)
	if err != nil {
		return false, err
	}
	t, err := d.deviceTarget(conn, token)
	if err != nil {
		return false, err
	}
	identity, err := a.Identity(ctx, t)
	if err != nil {
		return false, err
	}
	return identity != "" && conn.Adapter+":"+identity == conn.DeviceIdentity, nil
}

// CheckDeviceTrust reads the identity of the device with the stored credential
// over a connection that accepts nothing but the given CA certificates. No
// identity is claimed and no alert or credential state is changed.
func (d *Deployer) CheckDeviceTrust(ctx context.Context, conn store.ConnectionProfile, rootsPEM string) (identity string, err error) {
	host := net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port))
	until, err := d.Pauses.PausedUntil(ctx, host)
	if err != nil {
		return "", err
	}
	if until.After(d.Clock.Now()) {
		return "", causes.With(remote.Errorf(remote.RateLimited, "the device asked us to wait before testing"), causes.DeviceRateLimited, map[string]any{"endpoint": host, "retryAt": until})
	}
	a, err := d.Adapters.Get(conn.Adapter)
	if err != nil {
		return "", err
	}
	token, err := d.Keys.Credential(ctx, d.DB.SQL(), conn.AuthSecretID, conn.ID, keystore.PurposeDeviceToken)
	if err != nil {
		return "", err
	}
	// A pin that is still accepted would let the test pass without the new CA.
	tlsCfg, err := netguard.DeviceTLS(conn.Host, nil, rootsPEM, d.Clock.Now)
	if err != nil {
		return "", err
	}
	// An adapter words a failed handshake in its own way. Keep the verdict.
	var untrusted atomic.Bool
	verify := tlsCfg.VerifyConnection
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		err := verify(cs)
		if err != nil {
			untrusted.Store(true)
		}
		return err
	}
	identity, err = a.Identity(ctx, d.deviceTargetOver(conn, token, tlsCfg))
	if err != nil && untrusted.Load() {
		return "", netguard.ErrUntrusted
	}
	if err != nil || identity == "" {
		return "", err
	}
	return conn.Adapter + ":" + identity, nil
}

// ConditionDeviceIdentity is the alert of a profile whose address now answers as
// another device than the one recorded, or as one another profile reaches.
const ConditionDeviceIdentity = "device_identity"

// ClaimIdentity records that the device belongs to this tenant. An installation
// without tenants claims nothing.
func (d *Deployer) ClaimIdentity(ctx context.Context, adapter, said string) error {
	ns, ok := d.Adapters.ClaimNamespace(adapter)
	if !ok || d.Environments.TenantNetworks == nil {
		return nil
	}
	if d.ClaimDevice == nil {
		return remote.Errorf(remote.Terminal, "the device claim could not be verified; contact the platform administrator")
	}
	if err := d.ClaimDevice(ctx, ns, said); errors.Is(err, store.ErrConflict) {
		return remote.Errorf(remote.Terminal, "this device already belongs to another tenant of this installation, so nothing was changed on it. Contact the platform administrator")
	} else if err != nil {
		return remote.Errorf(remote.Terminal, "the device claim could not be verified; contact the platform administrator")
	}
	return nil
}

// checkIdentity validates and persists the authenticated identity before a
// target escapes. The local queue stays keyed by profile even on first contact.
// Hold the additional process lock through the end of the entire job pass.
func (d *Deployer) checkIdentity(ctx context.Context, conn store.ConnectionProfile, t adapters.Target) error {
	a, err := d.Adapters.Get(conn.Adapter)
	if err != nil {
		return remote.New(remote.Terminal, "adapter", err)
	}
	said, err := a.Identity(ctx, t)
	if err != nil {
		if causes.Of(err).Code == causes.DeviceIdentityChanged {
			if alertErr := d.Audit.RaiseAlert(ctx, d.DB.SQL(), "connection_profile", conn.ID, ConditionDeviceIdentity, causes.Sentence(causes.Of(err), false)); alertErr != nil {
				return alertErr
			}
		}
		return err
	}
	if said == "" {
		return remote.Errorf(remote.Terminal, "the device did not report an identity")
	}
	identity := conn.Adapter + ":" + said
	if conn.DeviceIdentity == "" || conn.DeviceIdentity == identity {
		// Recheck existing pins too: a pre-split pin is not a platform claim.
		if err := d.ClaimIdentity(ctx, conn.Adapter, said); err != nil {
			return err
		}
		if err := processwork.LockDevice(ctx, identity); err != nil {
			return err
		}
	}
	stop := func(code, message string, evidence map[string]any) error {
		if err := d.Audit.RaiseAlert(ctx, d.DB.SQL(), "connection_profile", conn.ID, ConditionDeviceIdentity, message); err != nil {
			return err
		}
		return causes.With(remote.Errorf(remote.Terminal, "%s", message), code, evidence)
	}
	switch {
	case conn.DeviceIdentity == "":
		err := d.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := store.RecordDeviceIdentity(ctx, tx, conn.ID, identity); err != nil {
				return err
			}
			return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "connection_profile.device_identified", ObjectType: "connection_profile", ObjectID: conn.ID,
				Detail: map[string]any{"device": identity}})
		})
		if errors.Is(err, store.ErrConflict) {
			other, oerr := store.ConnectionProfileByIdentity(ctx, d.DB.SQL(), identity)
			if oerr == nil && other.ID != conn.ID {
				return stop(causes.DeviceSharedByProfiles, fmt.Sprintf("%s:%d is the same device as connection profile %q (%s): a device has one connection profile, and nothing was written; remove one of the two",
					conn.Host, conn.Port, other.Name, said), map[string]any{"endpoint": net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port)), "device": said, "otherProfile": other.Name})
			}
			// The identity was recorded by a concurrent call for this profile.
			if cur, gerr := store.GetConnectionProfile(ctx, d.DB.SQL(), conn.ID); gerr == nil && cur.DeviceIdentity == identity {
				return nil
			}
		}
		return err
	case conn.DeviceIdentity != identity:
		recorded := strings.TrimPrefix(conn.DeviceIdentity, conn.Adapter+":")
		return stop(causes.DeviceIdentityChanged, fmt.Sprintf("%s:%d now answers as another device (%s, recorded %s): nothing was written. If this is the replacement, connect it on the page of the system. If not, check the address",
			conn.Host, conn.Port, said, recorded), map[string]any{"endpoint": net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port)), "device": said, "recordedDevice": recorded})
	}
	return d.Audit.CloseAlert(ctx, d.DB.SQL(), "connection_profile", conn.ID, ConditionDeviceIdentity)
}

func (d *Deployer) allowed(ctx context.Context, s subject) error {
	if err := d.Environments.CheckCAProfile(ctx, d.DB.SQL(), s.ca); err != nil {
		return remote.New(remote.Terminal, "refused", err)
	}
	_, console := s.adapter.(adapters.ConsoleBinding)
	if local, ok := d.Local.(consoleListener); ok && console && s.adapter.Manifest().Capabilities.InProcess {
		ap, _ := local.ConsoleListener()
		target, _ := d.consoleTarget(ap)
		if err := target.checkEnvironment(s.conn.Environment, s.consumer.Environment); err != nil {
			return &engine.Parked{Reason: err.Error()}
		}
	}
	if fixed := s.adapter.Manifest().Connection; fixed != nil {
		if parked := fixedAttention(s.conn, fixed); parked != nil {
			return parked
		}
	}
	if s.conn.Status == store.StatusCredentialRejected {
		return rejectedConnection(s.conn)
	}
	if c := s.adapter.Manifest().Capabilities; c.RequiresMaintenanceWindow {
		return remote.Errorf(remote.Terminal, "this release cannot yet deliver to targets that require maintenance windows")
	} else if c.AsyncExternalActor && s.dep.Mode == ModeImport {
		return remote.Errorf(remote.Terminal, "an asynchronous delivery must name a binding approved to receive the key")
	}
	return nil
}

func rejectedConnection(conn store.ConnectionProfile) error {
	return causes.With(remote.Errorf(remote.Terminal, "connection profile %s: credential was rejected and needs operator attention", conn.Name),
		causes.CredentialRejected, nil)
}

// Gate implements engine.Handler.
func (d *Deployer) Gate(ctx context.Context, job engine.Job, _ string) error {
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	if err := pauseGate(s); err != nil {
		return d.goesOnLater(ctx, job, err)
	}
	if err := d.checkVersionRevoked(ctx, s.ver.ID); err != nil {
		return err
	}
	if err := d.gate(ctx, job, s); err != nil {
		return err
	}
	if err := d.checkImportPlacement(ctx, s); err != nil {
		return err
	}
	if s.ver.ImportRestriction == store.DiscoveryImportExpired {
		return nil // Allowed only on the binding checked above.
	}
	ended, err := acme.Ended(ctx, d.DB.SQL(), s.ca.ID, s.ver.NotBefore, s.ver.NotAfter, d.Clock.Now())
	if err != nil {
		return remote.New(remote.Retryable, "read the CA's time", err)
	}
	if ended {
		return causes.With(remote.Errorf(remote.Terminal, "this version expired on %s and is not deployed", s.ver.NotAfter.UTC().Format(time.RFC3339)),
			causes.VersionExpired, map[string]any{"notAfter": s.ver.NotAfter.UTC().Format(time.RFC3339)})
	}
	return nil
}

// A paused consumer, including one restored from backup, permits no contact.
func pauseGate(s subject) error {
	if s.consumer.Paused {
		return engine.Yielding(&engine.Wait{After: time.Minute, Reason: "the consumer is paused", Free: true})
	}
	return nil
}

// gate is what deliveries and rollbacks share.
func (d *Deployer) gate(ctx context.Context, job engine.Job, s subject) error {
	if err := d.allowed(ctx, s); err != nil {
		return err
	}
	bindings, err := store.ListBindings(ctx, d.DB.SQL(), s.consumer.ID, s.cert.ID)
	if err != nil {
		return err
	}
	if len(s.places) == 0 {
		if err := checkBindingReview(job.Params[reviewedBindingsParam], bindings); err != nil {
			return err
		}
	}
	scope := approval.Scope{Certificate: s.cert.ID, CAProfile: s.cert.CAProfileID, Consumer: s.consumer.ID, Connection: s.conn.ID}
	for _, b := range bindings {
		scope.Bindings = append(scope.Bindings, b.ID)
	}
	if err := d.Approvals.Gate(ctx, job, scope); err != nil {
		return err
	}
	if err := CheckServiceApply(ctx, d.DB.SQL(), s.conn.ID, placeIDs(s.places), job.ID); err != nil {
		return err
	}
	if s.adapter.Manifest().Capabilities.AsyncExternalActor {
		if err := workerchan.CheckDeliveryMode(ctx, d.DB.SQL(), s.conn.ID); err != nil {
			return err
		}
	}
	if s.adapter.Manifest().Capabilities.AsyncExternalActor && d.Workers != nil {
		_, err := d.Workers.OutboundHost(ctx, s.conn.ID)
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return parked
		}
	}
	return nil
}

func (d *Deployer) hosts(ctx context.Context, job engine.Job) ([]string, error) {
	s, err := d.load(ctx, job)
	if err != nil {
		return nil, err
	}
	return d.previewHosts(s)
}

// SlowRecovery only applies to delivery of an existing version.
func (d *Deployer) SlowRecovery(job engine.Job) bool {
	return job.Kind == Kind && job.Params["action"] == approval.ActionDeliver && job.Params[ParamMode] == ""
}

// Steps implements engine.Handler.
func (d *Deployer) Steps(job engine.Job) []engine.Step {
	if job.Params[ParamAtomicBinding] == "true" {
		steps := []engine.Step{{Name: stepPlan, Do: d.plan, Hosts: d.hosts},
			{Name: stepBind, Do: d.atomicBind, Reconcile: d.reconcileAtomicBind, ReadBackAllowed: d.readBackAllowed, Hosts: d.hosts}}
		if job.Params[ParamAtomicApply] == "true" {
			steps = append(steps, d.serviceApplyStep(stepApply, false, false))
		}
		return append(steps, engine.Step{Name: stepVerify, Do: d.verifyAtomic, Hosts: d.hosts})
	}
	steps := []engine.Step{
		{Name: stepPlan, Do: d.plan, Hosts: d.hosts},
		{Name: stepStage, Do: d.stage, Hosts: d.hosts},
		{Name: stepImport, Do: d.importStep, Reconcile: d.reconcileImport, Hosts: d.hosts},
		{Name: stepChain, Do: d.chain, Reconcile: d.reconcileChain, Hosts: d.hosts},
	}
	if job.Params[ParamMode] == ModeImport {
		return steps
	}
	phase := func(control bool, f func(context.Context, engine.Job, bool) error) func(context.Context, engine.Job) error {
		return func(ctx context.Context, job engine.Job) error { return f(ctx, job, control) }
	}
	reconcile := func(control bool) func(context.Context, engine.Job) (bool, error) {
		return func(ctx context.Context, job engine.Job) (bool, error) { return d.reconcileBind(ctx, job, control) }
	}
	steps = append(steps, engine.Step{Name: stepBind, Do: phase(false, d.bind), Reconcile: reconcile(false), ReadBackAllowed: d.readBackAllowed, Hosts: d.hosts})
	if job.Params[ParamAtomicApply] == "true" {
		steps = append(steps, d.serviceApplyStep(stepApply, false, false))
	}
	steps = append(steps, engine.Step{Name: stepVerify, Do: phase(false, d.verify)},
		engine.Step{Name: stepBindControl, Do: phase(true, d.bind), Reconcile: reconcile(true), ReadBackAllowed: d.readBackAllowed, Hosts: d.hosts})
	if job.Params[ParamAtomicApply] == "true" {
		steps = append(steps, d.serviceApplyStep(stepApplyControl, false, true))
	}
	return append(steps, engine.Step{Name: stepVerifyControl, Do: phase(true, d.verify)})
}

// A late view of an eventually consistent system cannot settle the write
// under a refusal. A final read after exhaustion is only for synchronous binds.
func (d *Deployer) readBackAllowed(ctx context.Context, job engine.Job, exhausted bool) (bool, error) {
	s, err := d.load(ctx, job)
	if err != nil {
		return false, err
	}
	caps := s.adapter.Manifest().Capabilities
	return !caps.EventuallyConsistentReadBack && (!exhausted || !caps.AsyncExternalActor), nil
}

func (d *Deployer) connected(ctx context.Context, job engine.Job) (subject, adapters.Target, adapters.Request, error) {
	s, err := d.load(ctx, job)
	if err != nil {
		return s, adapters.Target{}, adapters.Request{}, err
	}
	req, err := s.request()
	if err != nil {
		return s, adapters.Target{}, req, err
	}
	t, err := d.target(ctx, s.conn.ID)
	return s, t, req, d.fixedRegistrationWait(ctx, s.conn, err, true)
}

// update applies a change to the deployment row.
func (d *Deployer) update(ctx context.Context, id string, change func(*store.Deployment)) error {
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		return d.updateIn(ctx, tx, id, change)
	})
}

func (d *Deployer) updateIn(ctx context.Context, tx *sql.Tx, id string, change func(*store.Deployment)) error {
	dep, err := store.GetDeployment(ctx, tx, id)
	if err != nil {
		return err
	}
	before := dep.State
	change(&dep)
	dep.Updated = d.Clock.Now()
	if err := store.UpdateDeployment(ctx, tx, dep); err != nil {
		return err
	}
	if dep.State == before {
		return nil
	}
	return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.state", ObjectType: "deployment", ObjectID: id,
		Detail: audit.MCPDetail(ctx, map[string]any{"from": before, "to": dep.State, "stage": dep.Stage, "consumer": dep.ConsumerID})})
}

// reached records a stage. Stages only move forward.
func (d *Deployer) reached(ctx context.Context, id, stage string) error {
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		return d.reachedIn(ctx, tx, id, stage)
	})
}

func (d *Deployer) reachedIn(ctx context.Context, tx *sql.Tx, id, stage string) error {
	dep, err := store.GetDeployment(ctx, tx, id)
	if err != nil {
		return err
	}
	if slices.Index(store.Stages, stage) <= slices.Index(store.Stages, dep.Stage) {
		return nil
	}
	now := d.Clock.Now()
	dep.Stage, dep.Updated = stage, now
	switch stage {
	case "staged":
		dep.Staged = now
	case "imported":
		dep.Imported = now
	case "bound":
		dep.Bound = now
	case "verified":
		dep.Verified = now
	}
	if err := store.UpdateDeployment(ctx, tx, dep); err != nil {
		return err
	}
	return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment." + stage, ObjectType: "deployment", ObjectID: id,
		Detail: map[string]any{"consumer": dep.ConsumerID, "version": dep.VersionID}})
}

// supersedes lists the leaves of the other versions of a certificate.
func (d *Deployer) supersedes(ctx context.Context, ver store.Version) ([]string, error) {
	all, err := store.ListVersions(ctx, d.DB.SQL(), ver.CertificateID)
	if err != nil {
		return nil, remote.New(remote.Retryable, "list versions", err)
	}
	var out []string
	for _, v := range all {
		if v.ID != ver.ID {
			out = append(out, v.Fingerprint)
		}
	}
	return out, nil
}

// pairing returns the bindings to deliver to, after checking each against the
// adapter.
func (d *Deployer) pairing(ctx context.Context, s subject, review, targets string, preview bool) ([]store.Binding, []adapters.Binding, error) {
	bindings, err := store.ListBindings(ctx, d.DB.SQL(), s.consumer.ID, s.cert.ID)
	if err != nil {
		return nil, nil, remote.New(remote.Retryable, "load bindings", err)
	}
	if err := checkBindingReview(review, bindings); err != nil {
		return nil, nil, err
	}
	// Plans, including resumed pre-upgrade jobs and unplanned retries,
	// must never adopt an unadmitted first delivery. Preview is read-only
	// and shows the full scope of an explicit operator delivery.
	if !preview {
		// An operator can remove a place before planning. The remaining
		// intersection may shrink, but never grows beyond admission.
		ids := strings.Split(targets, ",")
		bindings = slices.DeleteFunc(bindings, func(b store.Binding) bool {
			return b.FirstDelivery != "" || targets != "" && !slices.Contains(ids, b.ID)
		})
	}
	if len(bindings) == 0 {
		return nil, nil, remote.Errorf(remote.Terminal, "consumer %s has no binding for this certificate", s.consumer.Name)
	}
	m := s.adapter.Manifest()
	var out []adapters.Binding
	for i, b := range bindings {
		sel := adapters.Binding{Kind: b.Kind, Params: b.Params}
		kind, ok := m.KindAt(b.Kind, b.Params)
		if !ok {
			return nil, nil, remote.Errorf(remote.Terminal, "unknown binding kind %q", b.Kind)
		}
		if err := s.adapter.CheckBinding(sel); err != nil {
			return nil, nil, remote.New(remote.Terminal, "binding", err)
		}
		if kind.ReadBackOnly {
			// Older versions accepted endpoints here. Review the saved pairing
			// above, but never include those addresses in a new delivery plan.
			bindings[i].Endpoints = []store.Endpoint{}
		}
		if len(b.Endpoints) == 0 && !kind.EndpointOptional && !kind.EndpointFromTarget && !kind.ReadBackOnly {
			return nil, nil, remote.Errorf(remote.Terminal, "binding %q has no endpoint to verify", b.Kind)
		}
		out = append(out, sel)
	}
	return bindings, out, nil
}

func (d *Deployer) checkPairedServiceApply(ctx context.Context, s subject, bindings []store.Binding, jobID string) error {
	ids := make([]string, 0, len(bindings))
	for _, b := range bindings {
		ids = append(ids, b.ID)
	}
	return CheckServiceApply(ctx, d.DB.SQL(), s.conn.ID, ids, jobID)
}

// plan records what is selected at every place, before anything changes.
func (d *Deployer) plan(ctx context.Context, job engine.Job) error {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	if job.Params[ParamMode] == ModeImport || len(s.places) > 0 {
		if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) { dep.State = StateRunning }); err != nil {
			return err
		}
		_, err = s.adapter.Plan(ctx, t, req, selections(s.places))
		return err
	}
	review := job.Params[reviewedBindingsParam]
	targets, pinned := job.Params[ParamDeliveryTargets]
	if pinned && targets == "" {
		// A pre-upgrade delivery had no remaining destination at migration.
		return remote.Errorf(remote.Terminal, "the bindings changed. Review the delivery again")
	}
	bindings, wanted, err := d.pairing(ctx, s, review, targets, false)
	if err != nil {
		return err
	}
	if err := d.checkPairedServiceApply(ctx, s, bindings, job.ID); err != nil {
		return err
	}
	if err := d.checkPriorAtomicWrite(ctx, s, wanted, s.dep.ID, s.dep.ID); err != nil {
		return err
	}
	if req.Supersedes, err = d.supersedes(ctx, s.ver); err != nil {
		return err
	}
	plan, err := s.adapter.Plan(ctx, t, req, wanted)
	var alone *adapters.PlaceError
	if errors.As(err, &alone) {
		return refusedRead(err)
	}
	if err != nil {
		return err
	}
	if len(plan.Held) != 0 && len(plan.Places) == 0 {
		first := plan.Held[wanted[0].Key()]
		if first == nil {
			return remote.Errorf(remote.Terminal, "the adapter did not plan binding %q", wanted[0].Key())
		}
		if err := d.apartUnplanned(ctx, job, s, bindings, plan.Held); err != nil {
			return remote.New(remote.Retryable, "separate a held place", err)
		}
		return refusedRead(first)
	}
	m := s.adapter.Manifest()
	control := false
	_, atomic := s.adapter.(adapters.AtomicBindingAdapter)
	var records []store.DeploymentBinding
	// What the device does not say about the end of validity of a replaced
	// certificate is taken from VERNIMP's own versions when it is one of them.
	known, err := store.ListVersions(ctx, d.DB.SQL(), s.cert.ID)
	if err != nil {
		return remote.New(remote.Retryable, "list versions", err)
	}
	var acks map[string]string
	agreed := map[string]string{} // by whom, for each binding
	if atomic {
		acks = d.atomicRollbackPlan(ctx, s, &plan, known, bindingIDs(bindings))
	}
	places := map[string]adapters.Place{}
	for _, p := range plan.Places {
		places[p.Key] = p
	}
	var receipts map[string]string
	_ = json.Unmarshal([]byte(job.Params[ParamLossyRollback]), &receipts)
	for i, b := range bindings {
		if token := acks[b.ID]; token != "" {
			if agreed[b.ID], err = d.agreedLoss(ctx, job, s, t, b, places[wanted[i].Key()], token, receipts); err != nil {
				return err
			}
		}
	}
	var held []separated
	for i, b := range bindings {
		kind, _ := m.KindAt(b.Kind, b.Params)
		place, ok := places[wanted[i].Key()]
		if why := plan.Held[wanted[i].Key()]; !ok && why != nil && kind.OwnConsumer {
			held = append(held, separated{binding: b.ID, why: why})
			continue
		}
		if !ok {
			return remote.Errorf(remote.Terminal, "the adapter did not plan binding %q", wanted[i].Key())
		}
		control = control || kind.AffectsControlChannel
		if kind.ReadBackOnly && place.Endpoint != nil {
			return remote.Errorf(remote.Terminal, "a read-back-only binding cannot declare a TLS verification endpoint")
		}
		if kind.EndpointFromTarget {
			ep := place.Endpoint
			if ep == nil || ep.Host == "" || ep.Port < 1 || ep.Port > 65535 ||
				(kind.PublicEndpoint && (ep.Port != 443 || ep.SNI != ep.Host)) {
				return remote.Errorf(remote.Terminal, "the adapter did not discover an exact HTTPS verification endpoint")
			}
			b.Endpoints = []store.Endpoint{AddressEndpoint(store.Endpoint{Host: ep.Host, Port: ep.Port, SNI: ep.SNI}, b.Endpoints, s.cert.Names)}
		}
		if s.adapter.Manifest().Capabilities.AsyncExternalActor {
			place.ReplacesNotAfter, _, err = workerReplacementExpiry(ctx, d.DB.SQL(), place.ReplacesFingerprint, place.ReplacesNotAfter)
			if err != nil {
				return remote.New(remote.Retryable, "read previous certificate expiry", err)
			}
		} else if place.ReplacesNotAfter.IsZero() && place.ReplacesFingerprint != "" {
			if i := slices.IndexFunc(known, func(v store.Version) bool { return v.Fingerprint == place.ReplacesFingerprint }); i >= 0 {
				place.ReplacesNotAfter = known[i].NotAfter
			}
		}
		record := store.DeploymentBinding{DeploymentID: s.dep.ID, Key: place.Key, BindingID: b.ID, Kind: b.Kind, Params: b.Params,
			ControlChannel: kind.AffectsControlChannel, Endpoints: b.Endpoints, Previous: place.Current, Replaces: place.Replaces,
			ReplacesFingerprint: place.ReplacesFingerprint, ReplacesNotAfter: place.ReplacesNotAfter, LossyBaseline: place.LossyBaseline}
		if place.Factory != nil {
			factory := store.FactoryCertificate(*place.Factory)
			record.Factory = &factory
		}
		records = append(records, record)
	}
	if err := d.checkStillRestored(ctx, job.Params[ParamFollows], records); err != nil {
		return err
	}
	// The key the management listener has now has to be accepted again if the
	// change is ever rolled back. It is recorded whether the profile is verified
	// by pins or by trusted roots: a rollback needs it in both cases.
	pinBefore := ""
	if control {
		res := d.probe(ctx, s, store.Endpoint{Host: s.conn.Host, Port: s.conn.Port}, s.ver.Fingerprint, adapters.BindingKind{}, nil)
		if res.Error != "" {
			return remote.Errorf(remote.Retryable, "observe the management listener: %s", res.Error)
		}
		pinBefore = res.ServedLeafSPKI
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		// The adapter read can span many polls. Check again in the transaction
		// that freezes the plan, before even the first place is recorded.
		if review != "" {
			current, err := store.ListBindings(ctx, tx, s.consumer.ID, s.cert.ID)
			if err != nil {
				return err
			}
			if err := checkBindingReview(review, current); err != nil {
				return err
			}
		}
		for _, r := range records {
			if err := store.CreateDeploymentBinding(ctx, tx, r); err != nil {
				return err
			}
			if token := acks[r.BindingID]; token != "" {
				var fallback *store.FactoryCertificate
				if r.Factory != nil {
					summary := *r.Factory
					summary.DER = nil
					fallback = &summary
				}
				if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: agreed[r.BindingID], Action: "deployment.lossy_rollback_acknowledged",
					ObjectType: "deployment", ObjectID: s.dep.ID, Detail: map[string]any{"binding": r.BindingID, "receipt": token, "rollback": fallback}}); err != nil {
					return err
				}
			}
		}
		if err := d.separateIn(ctx, tx, job, s, held); err != nil {
			return err
		}
		dep, err := store.GetDeployment(ctx, tx, s.dep.ID)
		if err != nil {
			return err
		}
		dep.State, dep.ManagementPinBefore, dep.Updated = StateRunning, pinBefore, d.Clock.Now()
		if atomic {
			dep.ObjectName = plan.ObjectName
		}
		return store.UpdateDeployment(ctx, tx, dep)
	})
}

func (d *Deployer) stage(ctx context.Context, job engine.Job) error {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	name, err := s.adapter.Stage(ctx, t, req)
	if err != nil {
		return err
	}
	if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) { dep.ObjectName = name }); err != nil {
		return err
	}
	return d.reached(ctx, s.dep.ID, "staged")
}

// imported reads back whether the object is on the target with our certificate.
func (d *Deployer) imported(ctx context.Context, s subject, t adapters.Target, origin adapters.ImportOrigin) (bool, error) {
	st, err := s.adapter.ReadBack(ctx, t, s.dep.ObjectName, nil)
	if err != nil || !st.ObjectExists {
		return false, err
	}
	if st.ObjectFingerprint == "" {
		return false, remote.Errorf(remote.Retryable, "object %s is on the target but its certificate cannot be read", s.dep.ObjectName)
	}
	if st.ObjectFingerprint != s.ver.Fingerprint {
		return false, remote.Errorf(remote.Conflict, "object %s on the target holds a different certificate; it is not overwritten", s.dep.ObjectName)
	}
	return true, d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := d.reachedIn(ctx, tx, s.dep.ID, "imported"); err != nil {
			return err
		}
		if origin == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, "UPDATE deployments SET import_origin=? WHERE id=?", origin, s.dep.ID)
		return err
	})
}

func (d *Deployer) reconcileImport(ctx context.Context, job engine.Job) (bool, error) {
	s, t, _, err := d.connected(ctx, job)
	if err != nil {
		return false, err
	}
	ok, err := d.imported(ctx, s, t, "")
	if err != nil || ok {
		return ok, err
	}
	// One fresh attempt allows a lost artifact answer to recover. A second
	// negative report with an absent leaf needs operator attention.
	return false, d.parkWorkerWrite(ctx, s, job, stepImport, workerchan.ImportPFX, causes.WorkerImportRefused, 2)
}

func (d *Deployer) importStep(ctx context.Context, job engine.Job) error {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	if err := checkPlacesBeforeImport(ctx, s.adapter, t, req, selections(s.places)); err != nil {
		return err
	}
	caps := s.adapter.Manifest().Capabilities
	// Only the pull worker can attest that a present key came from its own
	// protected import list; an inventory match must not skip its import lease.
	if !caps.AsyncExternalActor {
		if done, err := d.imported(ctx, s, t, ""); err != nil || done {
			return err
		}
	} else if d.Workers != nil {
		unknown, err := d.Workers.HasInvalidatedWrite(ctx, job.ID, workerchan.ImportPFX)
		if err != nil {
			return err
		}
		if unknown {
			// This read-back must precede any replay. A present key alone does
			// not prove agent ownership: the import may have been invalidated
			// before fetching, so let the agent check its protected import list.
			if _, err := s.adapter.ReadBack(ctx, t, s.dep.ObjectName, nil); err != nil {
				return err
			}
		}
	}
	if caps.ReceivesPrivateKey && !caps.AsyncExternalActor {
		if req.Key, err = d.versionKey(ctx, s, req); err != nil {
			return err
		}
	}
	// After any read-back of an earlier import and before this one: the
	// selection the plan saw must still be there for the key to leave.
	if err := checkLiveSelectionsBeforeImport(ctx, s.adapter, t, req, s.places); err != nil {
		return err
	}
	var origin adapters.ImportOrigin
	if recorder, ok := s.adapter.(adapters.ImportRecorder); ok {
		origin, err = recorder.ImportWithOrigin(ctx, t, req, s.dep.ObjectName)
	} else {
		err = s.adapter.Import(ctx, t, req, s.dep.ObjectName)
	}
	if err != nil {
		return err
	}
	done, err := d.imported(ctx, s, t, origin)
	if err != nil {
		return err
	}
	if !done {
		return remote.Errorf(remote.Retryable, "the target reported success but object %s is not there", s.dep.ObjectName)
	}
	return nil
}

// versionKey opens the version's key for a target that receives it directly,
// and checks that it belongs to the leaf.
func (d *Deployer) versionKey(ctx context.Context, s subject, req adapters.Request) (vault.Secret, error) {
	sec, err := d.Keys.Get(s.keyUse(ctx), d.DB.SQL(), s.ver.KeySecretID, s.ver.OrderID, keystore.PurposeCertificateKey)
	if err != nil {
		return sec, remote.New(remote.Terminal, "open certificate key", err)
	}
	key, err := pki.ParsePKCS8(sec)
	if err != nil {
		return vault.Secret{}, remote.New(remote.Terminal, "certificate key", err)
	}
	if err := pki.KeyMatchesCertificate(key, req.Bundle.Leaf); err != nil {
		return vault.Secret{}, remote.New(remote.Terminal, "certificate key", err)
	}
	return sec, nil
}

// chain gives the target the intermediates it needs to serve the certificate.
func (d *Deployer) chain(ctx context.Context, job engine.Job) error {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	present, err := s.adapter.ChainPresent(ctx, t, req)
	if err != nil || present {
		return err
	}
	// The leaf can have been there before, or a while can have passed since it
	// was imported.
	if err := checkLiveSelectionsBeforeImport(ctx, s.adapter, t, req, s.places); err != nil {
		return err
	}
	return s.adapter.ImportChain(ctx, t, req)
}

func (d *Deployer) reconcileChain(ctx context.Context, job engine.Job) (bool, error) {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return false, err
	}
	return s.adapter.ChainPresent(ctx, t, req)
}

// probe observes one endpoint, expecting the leaf with fingerprint expected.
func (d *Deployer) probe(ctx context.Context, s subject, ep store.Endpoint, expected string, binding adapters.BindingKind, params map[string]string) tlsprobe.Result {
	host, port := ep.Host, ep.Port
	var roots *x509.CertPool
	if certs, err := pki.ParseCertificatesPEM([]byte(s.ca.IssuerRootsPEM)); err == nil {
		roots = x509.NewCertPool()
		for _, c := range certs {
			roots.AddCert(c)
		}
	}
	held, _ := pki.ParseCertificatesPEM([]byte(s.ver.ChainPEM))
	policy, protocol, err := d.bindingProbe(s.conn, s.adapter, adapters.Binding{Kind: binding.Kind, Params: params}, ep)
	if err != nil {
		return tlsprobe.Result{Error: err.Error(), ChainResult: tlsprobe.ChainUnreachable}
	}
	guard := d.Guard
	if binding.PublicEndpoint {
		policy = netguard.Policy{Hosts: []string{host}, PublicOnly: true}
		servers := d.PublicDNS
		if d.SelectPublicDNS != nil {
			servers = d.SelectPublicDNS(servers)
		}
		guard = &netguard.Guard{Resolver: publicDNSResolver(servers, d.Guard)}
		if d.FixedTests != nil {
			addr, p, err := net.SplitHostPort(d.FixedTests.Endpoints[host])
			ip := net.ParseIP(addr)
			portNumber, portErr := strconv.Atoi(p)
			if err != nil || ip == nil || !ip.IsLoopback() || portErr != nil || portNumber < 1 || portNumber > 65535 {
				return tlsprobe.Result{Error: "no loopback TLS endpoint was installed for this test hostname"}
			}
			host, port = addr, portNumber
			policy.Hosts = []string{host}
			guard = d.Guard
		}
	}
	return d.Prober.Probe(ctx, guard.Dialer(policy), tlsprobe.Request{
		Host: host, Port: port, SNI: ep.SNI, Expected: expected, Roots: roots, Held: held, Protocol: protocol,
	})
}

// changePins reads the pins of a connection profile, lets change compute the new
// list and writes it, all in one transaction, so that two writers never lose
// each other's update. It returns the pins before the change and whether
// anything changed.
func (d *Deployer) changePins(ctx context.Context, connectionID, action string, change func([]string) []string) (before []string, changed bool, err error) {
	err = d.DB.Tx(ctx, func(tx *sql.Tx) error {
		conn, err := store.GetConnectionProfile(ctx, tx, connectionID)
		if err != nil {
			return err
		}
		before = conn.Pins
		want := change(slices.Clone(before))
		if slices.Equal(want, before) {
			return nil
		}
		if err := store.SetConnectionPins(ctx, tx, connectionID, want); err != nil {
			return err
		}
		changed = true
		return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: action, ObjectType: "connection_profile", ObjectID: connectionID,
			Detail: map[string]any{"pins": want}})
	})
	return before, changed, err
}

// settlePins drops the pin of the replaced management key once the management
// listener is seen to serve the new certificate. Until then both stay
// acceptable, so a listener that switches late cannot lock the server out. Pins
// the operator configured for other keys are kept.
func (d *Deployer) settlePins(ctx context.Context, s subject) error {
	if len(s.phase(true)) == 0 {
		return nil
	}
	req, err := s.request()
	if err != nil {
		return err
	}
	return d.replacePin(ctx, s, s.dep.ManagementPinBefore, pki.SPKIFingerprint(req.Bundle.Leaf), s.ver.Fingerprint)
}

// replacePin exchanges the pin from for to, provided the management listener
// serves the leaf expected. The observation is made first; the pins are then
// read and written in one transaction.
func (d *Deployer) replacePin(ctx context.Context, s subject, from, to, expected string) error {
	if to == "" {
		return nil
	}
	swap := func(pins []string) []string {
		if len(pins) == 0 {
			return pins
		}
		want := slices.DeleteFunc(slices.Clone(pins), func(p string) bool { return p == from && from != to })
		if !slices.Contains(want, to) {
			want = append(want, to)
		}
		return want
	}
	conn, err := store.GetConnectionProfile(ctx, d.DB.SQL(), s.conn.ID)
	if err != nil {
		return err
	}
	if slices.Equal(swap(conn.Pins), conn.Pins) {
		return nil
	}
	if res := d.probe(ctx, s, store.Endpoint{Host: s.conn.Host, Port: s.conn.Port}, expected, adapters.BindingKind{}, nil); !res.FingerprintMatch {
		return nil
	}
	_, _, err = d.changePins(ctx, s.conn.ID, "connection.pins.replaced", swap)
	return err
}

// handover accepts one more management key before a change of the management
// certificate. It reports whether it added the pin, so that a change that
// certainly did not happen takes back that pin and nothing else.
func (d *Deployer) handover(ctx context.Context, connectionID, pin string) (bool, error) {
	_, added, err := d.changePins(ctx, connectionID, "connection.pins.handover", func(pins []string) []string {
		if slices.Contains(pins, pin) {
			return pins
		}
		return append(pins, pin)
	})
	if err != nil {
		return false, remote.New(remote.Retryable, "record management pins", err)
	}
	return added, nil
}

// controlWrite performs a change of the management certificate. The connection
// used to make it changes under it, so unless the change certainly did not
// happen the outcome is unknown and read back over a new connection.
func (d *Deployer) controlWrite(ctx context.Context, connectionID, pin string, write func(adapters.Target) error) error {
	added, err := d.handover(ctx, connectionID, pin)
	if err != nil {
		return err
	}
	t, err := d.target(ctx, connectionID)
	if err != nil {
		return err
	}
	if err = write(t); err != nil {
		switch remote.KindOf(err) {
		case remote.Terminal, remote.Conflict, remote.Unauthorized, remote.RateLimited, remote.Retryable:
			// Definitely not applied: the pin added for it is taken back.
			if added {
				if _, _, perr := d.changePins(ctx, connectionID, "connection.pins.restored", func(pins []string) []string {
					return slices.DeleteFunc(pins, func(p string) bool { return p == pin })
				}); perr != nil {
					return perr
				}
			}
			return err
		}
	}
	return &remote.Error{Kind: remote.Unknown, Msg: "the management certificate was changed; reading back over a new connection", Err: err}
}

func (d *Deployer) mark(ctx context.Context, places []store.DeploymentBinding, state string) error {
	return markIn(ctx, d.DB.SQL(), places, state)
}

func markIn(ctx context.Context, q store.Querier, places []store.DeploymentBinding, state string) error {
	for _, p := range places {
		if err := store.SetDeploymentBindingState(ctx, q, p.DeploymentID, p.Key, state); err != nil {
			return remote.New(remote.Retryable, "record binding state", err)
		}
	}
	return nil
}

// bound records that every place of a phase selects the new object.
func (d *Deployer) bound(ctx context.Context, s subject, control bool) error {
	if err := d.mark(ctx, s.phase(control), store.BindBound); err != nil {
		return err
	}
	if len(s.phase(control)) > 0 {
		if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) { dep.LastBind = d.Clock.Now() }); err != nil {
			return err
		}
	}
	if !control {
		return nil
	}
	if err := d.settlePins(ctx, s); err != nil {
		return err
	}
	return d.reached(ctx, s.dep.ID, "bound")
}

// observedSelections requires every affected place to hold either the intended
// object or the recorded previous selection. Empty needs explicit confirmation.
func observedSelections(caps adapters.Capabilities, places []store.DeploymentBinding, st adapters.State, intended string) bool {
	return len(places) > 0 && !caps.AsyncExternalActor && !caps.EventuallyConsistentReadBack && !slices.ContainsFunc(places, func(p store.DeploymentBinding) bool {
		if st.Selects(p.Key, intended) {
			return false
		}
		hasName := func(name string) bool { return name != "" }
		if st.EmptySelections[p.Key] {
			return slices.ContainsFunc(p.Previous, hasName)
		}
		got := st.Bindings[p.Key]
		return !slices.ContainsFunc(got, hasName) || !slices.Equal(got, p.Previous)
	})
}

func allSelected(places []store.DeploymentBinding, st adapters.State, object string) bool {
	return !slices.ContainsFunc(places, func(p store.DeploymentBinding) bool { return !st.Selects(p.Key, object) })
}

func incompleteSelection(places []store.DeploymentBinding, st adapters.State, intended string) error {
	if slices.ContainsFunc(places, func(p store.DeploymentBinding) bool { return st.Selects(p.Key, intended) }) {
		return engine.ErrReconciledIncomplete
	}
	return engine.ErrPreviousSelection
}

// recordConfigured keeps, per place, what the read-back from the system showed
// as selected there and when. A place the system could not say anything about
// keeps what it had.
func (d *Deployer) recordConfigured(ctx context.Context, depID string, places []store.DeploymentBinding, st adapters.State) error {
	now := d.Clock.Now()
	for _, p := range places {
		fp := st.Fingerprints[p.Key]
		if fp == "" && !st.EmptySelections[p.Key] {
			continue
		}
		if err := store.SetDeploymentBindingConfigured(ctx, d.DB.SQL(), depID, p.Key, fp, now); err != nil {
			return err
		}
	}
	return nil
}

func (d *Deployer) reconcileBind(ctx context.Context, job engine.Job, control bool) (bool, error) {
	s, t, _, err := d.connected(ctx, job)
	if err != nil {
		return false, err
	}
	places := s.phase(control)
	step := stepBind
	if control {
		step = stepBindControl
	}
	if err := d.refusedAfterWrite(ctx, s, job, step, places); err != nil {
		return false, err
	}
	st, stuck, err := d.readPlaces(ctx, s, t, places)
	if err != nil {
		return false, err
	}
	if err := d.recordConfigured(ctx, s.dep.ID, places, st); err != nil {
		return false, err
	}
	// What the host reported counts beside what it shows as selected.
	var refused []workerchan.BindOutcome
	again := false
	for _, p := range places {
		if stuck[p.Key] != nil {
			continue
		}
		out, err := d.hostBind(ctx, s, job, step, p, s.dep.ObjectName)
		if err != nil {
			return false, err
		}
		if len(s.places) > 1 && s.separable(p) && out.Failed && out.Current && out.Reason != causes.AgentLeaseExpired {
			if stuck == nil {
				stuck = map[string]error{}
			}
			stuck[p.Key] = causes.With(remote.Errorf(remote.Unknown, "the host refused the change"), workerWriteFailure(causes.WorkerBindRefused, 1, false, []workerchan.BindOutcome{out}).Code, nil)
			continue
		}
		if !st.Selects(p.Key, s.dep.ObjectName) {
			refused = append(refused, out)
			continue
		}
		if out.Failed && out.Current {
			// Written, so a rollback covers it; never recorded as bound.
			if err := d.mark(ctx, []store.DeploymentBinding{p}, store.BindWriting); err != nil {
				return false, err
			}
			if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) { dep.LastBind = d.Clock.Now() }); err != nil {
				return false, err
			}
			return false, parkWritten(p, out, false)
		}
		again = again || out.Unconfirmed()
	}
	if err := d.apart(ctx, job, s, stuck); err != nil {
		return false, err
	}
	if !allSelected(places, st, s.dep.ObjectName) {
		if observedSelections(s.adapter.Manifest().Capabilities, places, st, s.dep.ObjectName) {
			return false, incompleteSelection(places, st, s.dep.ObjectName)
		}
		return false, d.parkWorkerWrite(ctx, s, job, step, workerchan.Bind, causes.WorkerBindRefused, 1, refused...)
	}
	if again {
		// An earlier bind failed or was never reported: bind asks the host again.
		return false, nil
	}
	if job.Params[ParamAtomicApply] == "true" {
		return true, nil
	}
	return true, d.bound(ctx, s, control)
}

func (d *Deployer) bind(ctx context.Context, job engine.Job, control bool) (err error) {
	defer func() { err = d.goesOnLater(ctx, job, err) }()
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	places := s.phase(control)
	if len(places) == 0 {
		if job.Params[ParamAtomicApply] == "true" {
			return nil
		}
		return d.bound(ctx, s, control)
	}
	if len(places) == 1 && places[0].State == store.BindPlanned {
		// Before anything is asked: a wait here can be repeated without an end.
		if err := d.outsideWindow(ctx, d.DB.SQL(), job, s, places[0], false); err != nil {
			return err
		}
	}
	st, held, err := d.readPlaces(ctx, s, t, places)
	if err != nil {
		return err
	}
	if err := d.recordConfigured(ctx, s.dep.ID, places, st); err != nil {
		return err
	}
	if err := d.apart(ctx, job, s, held); err != nil {
		return err
	}
	if !st.ObjectExists || st.ObjectFingerprint != s.ver.Fingerprint {
		return remote.Errorf(remote.Conflict, "object %s is missing or holds another certificate; nothing is selected", s.dep.ObjectName)
	}
	step := stepBind
	if control {
		step = stepBindControl
	}
	for _, p := range places {
		if st.Selects(p.Key, s.dep.ObjectName) {
			out, err := d.hostBind(ctx, s, job, step, p, s.dep.ObjectName)
			if err != nil {
				return err
			}
			if !out.Unconfirmed() {
				continue
			}
			// The selection is in place but the host did not report that bind done.
			// Asking again writes nothing; a host that holds the binding refuses.
		} else if err := d.writtenOnce(ctx, s, job, step, p, s.dep.ObjectName, st.Bindings[p.Key]); err != nil {
			return err
		}
		if err := d.protectSelection(ctx, s, p, st, req.Bundle.Leaf); err != nil {
			return err
		}
		change := adapters.Change{From: p.Replaces, To: s.dep.ObjectName, FromFingerprint: p.ReplacesFingerprint, ToFingerprint: s.ver.Fingerprint}
		err := checkWrite(ctx, s.adapter, t, p, change)
		if err == nil {
			if err := d.mark(ctx, []store.DeploymentBinding{p}, store.BindWriting); err != nil {
				return err
			}
			if control {
				return d.controlWrite(ctx, s.conn.ID, pki.SPKIFingerprint(req.Bundle.Leaf), func(t adapters.Target) error {
					return s.adapter.Bind(ctx, t, selection(p), change)
				})
			}
			if err = s.adapter.Bind(ctx, t, selection(p), change); err == nil {
				continue
			}
			if causes.Of(err).Code != causes.DeliveryWindowClosed {
				return fmt.Errorf("%s: %w", p.Key, err)
			}
			out, failed := d.hostBind(ctx, s, job, step, p, s.dep.ObjectName)
			if failed != nil {
				return failed
			}
			if out.Job == "" {
				// No host has taken the change, so the place is as it was planned.
				if err := d.mark(ctx, []store.DeploymentBinding{p}, store.BindPlanned); err != nil {
					return err
				}
			}
		}
		var alone *adapters.PlaceError
		if errors.As(err, &alone) {
			// Nothing was written there. The others do not wait for it.
			current, failed := d.load(ctx, job)
			if failed != nil {
				return failed
			}
			if apart := d.apart(ctx, job, current, map[string]error{p.Key: err}); apart != nil {
				return apart
			}
		}
		return fmt.Errorf("%s: %w", p.Key, err)
	}
	st, held, err = d.readPlaces(ctx, s, t, places)
	if err != nil {
		return err
	}
	if err := d.recordConfigured(ctx, s.dep.ID, places, st); err != nil {
		return err
	}
	if len(held) != 0 {
		// The write began there. Its outcome goes with the place: read it first.
		current, err := d.load(ctx, job)
		if err != nil {
			return err
		}
		if err := d.apart(ctx, job, current, held); err != nil {
			return err
		}
	}
	if !allSelected(places, st, s.dep.ObjectName) {
		return remote.Errorf(remote.Retryable, "the target does not show the new selection")
	}
	if job.Params[ParamAtomicApply] == "true" {
		return nil
	}
	return d.bound(ctx, s, control)
}

func short(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

func (d *Deployer) alert(ctx context.Context, consumerID, condition string, problems []string) error {
	if len(problems) == 0 {
		return d.Audit.CloseAlert(ctx, d.DB.SQL(), "consumer", consumerID, condition)
	}
	return d.Audit.RaiseAlert(ctx, d.DB.SQL(), "consumer", consumerID, condition, strings.Join(problems, "; "))
}

// problem is an endpoint that did not serve what was expected, or could not be
// asked.
type problem struct {
	BindingID                  string
	Endpoint, Served, Expected string
	// Unobserved is why the probe could not tell; empty when it could.
	Unobserved string
}

func (p problem) String() string {
	if p.Unobserved != "" {
		return p.Endpoint + " could not be observed: " + p.Unobserved
	}
	return fmt.Sprintf("%s serves %s, expected %s", p.Endpoint, short(p.Served), short(p.Expected))
}

func texts(ps []problem) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// notServing is a verification that found endpoints not serving the certificate.
// Its text is the one the free-text fields have always carried; its cause is
// the evidence as fields.
type notServing struct {
	problems []problem
	err      *remote.Error
}

func (e *notServing) Error() string { return e.err.Error() }
func (e *notServing) Unwrap() error { return e.err }

// Cause implements cause.Causer.
func (e *notServing) Cause() causes.Cause {
	code := causes.EndpointNotObservable
	list := make([]map[string]any, 0, len(e.problems))
	var first map[string]any
	for _, p := range e.problems {
		m := map[string]any{"endpoint": p.Endpoint}
		if p.Unobserved == "" {
			code = causes.ServedOtherCertificate
			m["servedFingerprint"], m["expectedFingerprint"] = p.Served, p.Expected
		}
		list = append(list, m)
		if first == nil || (p.Unobserved == "" && first["servedFingerprint"] == nil) {
			first = m
		}
	}
	ev := map[string]any{"endpoints": list}
	for k, v := range first {
		ev[k] = v
	}
	return causes.Cause{Code: code, Evidence: ev}
}

// observe probes every endpoint of the places, records what was served and
// returns the endpoints that did not serve the expected leaf.
func (d *Deployer) observe(ctx context.Context, s subject, places []store.DeploymentBinding, purpose string, expected func(store.DeploymentBinding) string) ([]problem, error) {
	var mismatch []problem
	for _, p := range places {
		want := expected(p)
		binding, _ := s.adapter.Manifest().KindAt(p.Kind, p.Params)
		for _, ep := range p.Endpoints {
			res := d.probe(ctx, s, ep, want, binding, p.Params)
			if _, err := d.record(ctx, s, p.BindingID, ep, res, purpose, want); err != nil {
				return nil, err
			}
			at := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
			switch {
			case res.Error != "":
				mismatch = append(mismatch, problem{Endpoint: at, Unobserved: res.Error})
			case !res.FingerprintMatch:
				mismatch = append(mismatch, problem{BindingID: p.BindingID, Endpoint: at, Served: res.ServedLeafFingerprint, Expected: want})
			}
		}
	}
	return mismatch, nil
}

// record keeps what one probe of a binding's endpoint saw.
func (d *Deployer) record(ctx context.Context, s subject, bindingID string, ep store.Endpoint, res tlsprobe.Result, purpose, expected string) (store.Observation, error) {
	o := store.Observation{
		ID: store.NewID("obs"), DeploymentID: s.dep.ID, BindingID: bindingID, Host: ep.Host, Port: ep.Port, SNI: ep.SNI,
		Checked: d.Clock.Now(), ServedLeafFP: res.ServedLeafFingerprint, ServedNotAfter: res.ServedNotAfter,
		ServedNames:      res.ServedNames,
		FingerprintMatch: res.FingerprintMatch,
		ChainResult:      res.ChainResult, NameMatch: res.NameMatch, PresentedCerts: res.PresentedCerts, Error: res.Error,
		Purpose: purpose, Expected: expected,
	}
	if err := store.CreateObservation(ctx, d.DB.SQL(), o); err != nil {
		return o, remote.New(remote.Retryable, "record observation", err)
	}
	return o, nil
}

// verify sets "verified" only from what the endpoints served to a probe made
// here; atomic.go and probe.go hold to the same rule. A place without an
// endpoint stays "bound".
func (d *Deployer) verify(ctx context.Context, job engine.Job, control bool) error {
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	var places []store.DeploymentBinding
	for _, p := range s.phase(control) {
		if len(p.Endpoints) > 0 {
			places = append(places, p)
		}
	}
	if delay := s.adapter.Manifest().Capabilities.VerificationPropagationDelay; delay > 0 && len(places) > 0 {
		if until := s.dep.LastBind.Add(delay); until.After(d.Clock.Now()) {
			return &engine.Wait{After: until.Sub(d.Clock.Now()), Reason: "waiting for the change to propagate"}
		}
	}
	mismatch, err := d.observe(ctx, s, places, "deploy", func(store.DeploymentBinding) string { return s.ver.Fingerprint })
	if err != nil {
		return err
	}
	if len(mismatch) > 0 {
		if why := previousStillServed(s, places, mismatch); why.Code != "" {
			return d.parkConfiguredMismatch(ctx, s, why)
		}
		msg := strings.Join(texts(mismatch), "; ")
		if err := d.alert(ctx, s.consumer.ID, ConditionNotServing+s.cert.ID, texts(mismatch)); err != nil {
			return err
		}
		if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) { dep.LastError = msg }); err != nil {
			return err
		}
		return &notServing{problems: mismatch, err: remote.Errorf(remote.Retryable, "%s", msg)}
	}
	if err := d.mark(ctx, places, store.BindVerified); err != nil {
		return err
	}
	if !control {
		return nil
	}
	return d.conclude(ctx, s)
}

// conclude states what the last probes saw about chain and names, and sets
// "verified" if every place was observed serving the certificate.
func (d *Deployer) conclude(ctx context.Context, s subject) error {
	observations, err := store.ListObservations(ctx, d.DB.SQL(), s.dep.ID)
	if err != nil {
		return remote.New(remote.Retryable, "load observations", err)
	}
	if err := d.settleDelivery(ctx, s.dep.ID, true, true); err != nil {
		return err
	}
	if err := d.settlePins(ctx, s); err != nil {
		return err
	}
	places, err := store.ListDeploymentBindings(ctx, d.DB.SQL(), s.dep.ID)
	if err != nil {
		return remote.New(remote.Retryable, "load bindings", err)
	}
	ApplyProbePolicy(d.Adapters, s.consumer.Adapter, places)
	now := d.Clock.Now()
	if !allPlacesProbed(places) || !LatestProbesMatch(places, observations, s.ver.Fingerprint, now.Add(-probeAge), now) {
		return nil
	}
	return d.reached(ctx, s.dep.ID, "verified")
}

// Rejected implements engine.Handler.
func (d *Deployer) Rejected(ctx context.Context, job engine.Job, _ string, cause *remote.Error) error {
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	return d.reject(ctx, s.conn.ID, cause)
}

func (d *Deployer) reject(ctx context.Context, connectionID string, cause *remote.Error) error {
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := store.GetConnectionProfile(ctx, tx, connectionID)
		if err != nil {
			return err
		}
		if p.Status == store.StatusCredentialRejected || (cause.Subject != "" && p.AuthSecretID != cause.Subject) {
			return nil
		}
		if sent, err := secretstore.Refused(ctx, tx, p.AuthSecretID); err != nil || !sent {
			return err
		}
		if err := store.SetConnectionStatus(ctx, tx, connectionID, store.StatusCredentialRejected, cause.Error()); err != nil {
			return err
		}
		if err := d.Audit.RaiseAlert(ctx, tx, "connection_profile", connectionID, store.StatusCredentialRejected, cause.Error()); err != nil {
			return err
		}
		return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "credential.rejected", ObjectType: "connection_profile", ObjectID: connectionID, Outcome: audit.OutcomeFailed})
	})
}

// Finished implements engine.Handler. A bind or verification that fails for
// good is compensated, if the policy says so, by a rollback job.
func (d *Deployer) Finished(ctx context.Context, job engine.Job, step string, cause error) error {
	dep, err := store.GetDeployment(ctx, d.DB.SQL(), job.Params[ParamDeployment])
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	state, msg := StateSucceeded, ""
	switch job.State {
	case engine.JobFailed:
		state = StateFailed
	case engine.JobNeedsAttention:
		state = StateNeedsAttention
	}
	if cause != nil {
		msg = cause.Error()
	}
	if state == StateSucceeded {
		if dep.Stage == "bound" && dep.FailureCode == propagationPending {
			return d.completeWithReadBack(ctx, dep, func(x *store.Deployment) { x.State = state }, "")
		}
		if err := d.completeWithReadBack(ctx, dep, func(x *store.Deployment) {
			x.State, x.LastError, x.Cause, x.FailureCode, x.FailureEvidence = state, "", "", "", nil
		}, ""); err != nil {
			return err
		}
		if dep.Mode == ModeImport {
			return nil
		}
		return d.settleDelivery(ctx, dep.ID, false, true)
	}
	failure := fmt.Sprintf("step %s: %s", step, msg)
	why := causes.Of(cause)
	// Worker interruptions and service apply decisions have their own recovery
	// path. Other failures can compensate when the write journal and policy allow.
	var configured *configuredMismatchParked
	var held *selectionHeld
	workerUnavailable := slices.Contains([]string{causes.HostIdentityExpired, causes.HostSuspended, causes.HostRevoked, causes.HostInspectOnly, causes.WorkerBindingShared, causes.FederationNodeRestricted, causes.FederationNodeShortName}, why.Code)
	if !workerUnavailable && job.Params[recoveredForVerify] != "true" && why.Code != causes.ServiceApplyBlocked && !errors.As(cause, &configured) && !errors.As(cause, &held) &&
		slices.Contains([]string{stepBind, stepVerify, stepBindControl, stepVerifyControl}, step) {
		decision, err := d.compensates(ctx, job.ID, dep)
		if err != nil {
			return err
		}
		if decision.held && (why.Code == causes.DeviceUnreachable || why.Code == causes.Failed) {
			why = causes.Cause{Code: causes.DeliveryOutcomeUnknown, Evidence: map[string]any{
				"deliveryCode": why.Code, "deliveryEvidence": why.Evidence,
			}}
		}
		heldFact := decision.held && why.Code != causes.DeliveryOutcomeUnknown
		if heldFact || decision.canConfirmUpload {
			evidence := maps.Clone(why.Evidence)
			if evidence == nil {
				evidence = map[string]any{}
			}
			if heldFact {
				evidence["automaticRollbackHeld"] = true
			}
			if decision.canConfirmUpload {
				evidence["canConfirmUploadNotApplied"] = true
			}
			why.Evidence = evidence
		}
		if len(decision.unavailable) != 0 {
			why = causes.Cause{Code: causes.RollbackPreviousNotRetained, Evidence: map[string]any{"bindings": decision.unavailable, "deliveryCause": why}}
			msg += "; " + causes.Sentence(why, false)
			failure = fmt.Sprintf("step %s: %s", step, msg)
		}
		if decision.rollback {
			// The compensating rollback of a delivery runs under the approval the
			// delivery ran under, and under no other: it spends nothing.
			spec := RollbackSpec(dep, job.LockKey, job.Attempt, "system", approval.ActionRollbackCompensating)
			spec.Params["covers_job"] = job.ID
			if job.Params[ParamAtomicApply] == "true" {
				spec.Params[ParamAtomicApply] = "true"
			}
			spec.Admit = func(ctx context.Context, tx *sql.Tx, rollbackID string) (string, error) {
				err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.compensating_rollback_queued",
					ObjectType: "deployment", ObjectID: dep.ID,
					Detail: map[string]any{"job": rollbackID, "deliveryJob": job.ID, "approval": job.ApprovalID}})
				return job.ApprovalID, err
			}
			rollback, _, err := d.Jobs.Submit(ctx, spec)
			if err != nil {
				return err
			}
			if err := d.update(ctx, dep.ID, func(x *store.Deployment) {
				x.State, x.LastError, x.Cause, x.RollbackJobID = StateRollingBack, failure, failure, rollback.ID
				x.FailureCode, x.FailureEvidence = why.Code, why.Evidence
			}); err != nil {
				return err
			}
			return d.alert(ctx, dep.ConsumerID, ConditionFailed+dep.CertificateID, []string{failure + "; restoring the previous selection"})
		}
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		return d.recordDeliveryFailureIn(ctx, tx, dep, state, step, msg, why)
	})
}

// recordDeliveryFailureIn stores the step-prefixed failure, the text the shared
// alert carries, so supersession can match the alert to its delivery.
func (d *Deployer) recordDeliveryFailureIn(ctx context.Context, tx *sql.Tx, dep store.Deployment, state, step, msg string, why causes.Cause) error {
	failure := fmt.Sprintf("step %s: %s", step, msg)
	if err := d.updateIn(ctx, tx, dep.ID, func(x *store.Deployment) {
		x.State, x.LastError = state, failure
		x.FailureCode, x.FailureEvidence = why.Code, why.Evidence
	}); err != nil {
		return err
	}
	return d.Audit.RaiseAlert(ctx, tx, "consumer", dep.ConsumerID, ConditionFailed+dep.CertificateID, failure)
}

type compensationDecision struct {
	rollback         bool
	held             bool
	unavailable      []string
	canConfirmUpload bool
}

// compensates reports whether a failed deployment is to be rolled back.
func (d *Deployer) compensates(ctx context.Context, jobID string, dep store.Deployment) (compensationDecision, error) {
	// Intent and unknown write outcomes still own their places. A second
	// device write cannot be based on those journal states.
	var unresolved bool
	err := d.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM steps WHERE job_id=? AND state IN (?,?) AND name NOT IN (?,?,?))`,
		jobID, engine.StepIntended, engine.StepUnknown, stepPlan, stepVerify, stepVerifyControl).Scan(&unresolved)
	if err != nil {
		return compensationDecision{}, err
	}
	policy, err := store.GetPolicy(ctx, d.DB.SQL())
	if err != nil {
		return compensationDecision{}, err
	}
	places, err := store.ListDeploymentBindings(ctx, d.DB.SQL(), dep.ID)
	if err != nil {
		return compensationDecision{}, err
	}
	consumer, err := store.GetConsumer(ctx, d.DB.SQL(), dep.ConsumerID)
	if err != nil {
		return compensationDecision{}, err
	}
	a, err := d.Adapters.Get(consumer.Adapter)
	if err != nil {
		return compensationDecision{}, err
	}
	changed := RestorablePlaces(a.Manifest(), dep, places)
	caps := a.Manifest().Capabilities
	eligible := policy.AutoRollback && caps.CanRollback && len(changed) > 0
	if unresolved || (caps.EventuallyConsistentReadBack &&
		slices.ContainsFunc(changed, func(p store.DeploymentBinding) bool { return p.State == store.BindWriting })) {
		return compensationDecision{held: eligible, canConfirmUpload: caps.CanConfirmUploadNotApplied}, nil
	}
	var unavailable []string
	if _, atomic := a.(adapters.AtomicBindingAdapter); atomic && len(changed) > 0 {
		versions, err := store.ListVersions(ctx, d.DB.SQL(), dep.CertificateID)
		if err != nil {
			return compensationDecision{}, err
		}
		for _, place := range changed {
			if factory := rollbackFactory(place); factory != nil && d.Clock.Now().Before(factory.NotAfter) {
				continue
			}
			if place.ReplacesFingerprint == "" || d.retainedFingerprint(ctx, a, versions, place.Replaces) != place.ReplacesFingerprint {
				unavailable = append(unavailable, place.Key)
			}
		}
	}
	return compensationDecision{rollback: eligible && len(unavailable) == 0, unavailable: unavailable}, nil
}

// Retrying implements engine.Handler. A retry preserves newer writes and the
// selection read by any newer unfinished plan.
func (d *Deployer) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	if err := checkServiceApplyRetry(job); err != nil {
		return nil, err
	}
	if job.Params[recoveredForVerify] == "true" {
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_remove(params,?) WHERE id=?`, "$."+recoveredForVerify, job.ID); err != nil {
			return nil, err
		}
	}
	dep, err := store.GetDeployment(ctx, tx, job.Params[ParamDeployment])
	if err != nil {
		return nil, err
	}
	if dep.State == StateSuperseded {
		return nil, supersededError(dep.SupersededBy)
	}
	// An unresolved restart survives a newer job that only queued or parked.
	// Its own apply step still checks that the original selection is in place.
	openApply, err := HasOpenServiceApply(ctx, tx, job.ID)
	if err != nil {
		return nil, err
	}
	if dep.State == StateRollingBack {
		return nil, errors.New("this deployment is being rolled back; wait for that to finish")
	}
	if dep.RollbackJobID != "" {
		var unresolved bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM steps s JOIN jobs j ON j.id=s.job_id
			WHERE j.id=? AND j.state=? AND s.name IN (?,?) AND s.state IN (?,?))`,
			dep.RollbackJobID, engine.JobNeedsAttention, stepRestore, stepApply, engine.StepIntended, engine.StepUnknown).Scan(&unresolved); err != nil {
			return nil, err
		}
		if unresolved {
			why := causes.Cause{Code: causes.RollbackOutcomeUnknown, Evidence: map[string]any{"jobId": dep.RollbackJobID}}
			return nil, &engine.Parked{Code: why.Code, Evidence: why.Evidence, Reason: causes.Sentence(why, false)}
		}
	}
	// A verification that gave up has nothing to reconcile.
	steps := []string{stepVerify, stepVerifyControl}
	places, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
	if err != nil {
		return nil, err
	}
	// The bind steps write every place of the delivery's own copy, whatever
	// its state, so a retry is only allowed while every one of them is still
	// paired: a removed binding, or a place paired again since (a new binding
	// id), is not this delivery's to write any more.
	paired, err := store.ListBindings(ctx, tx, dep.ConsumerID, dep.CertificateID)
	if err != nil {
		return nil, err
	}
	var undone []store.DeploymentBinding
	for _, p := range places {
		if p.SupersededBy != "" {
			return nil, fmt.Errorf("binding %s is now managed by delivery %s; retry would write it again", p.BindingID, p.SupersededBy)
		}
		if !slices.ContainsFunc(paired, func(b store.Binding) bool { return b.ID == p.BindingID }) {
			return nil, fmt.Errorf("binding %s was removed or paired again since this delivery started; deliver the certificate again instead of retrying", p.BindingID)
		}
		if p.State == store.BindRestoring || p.State == store.BindRestored {
			undone = append(undone, p)
		}
	}
	if !openApply {
		active, err := store.NewerDeliveryInProgress(ctx, tx, dep.ID)
		if err != nil {
			return nil, err
		}
		if active {
			return nil, errors.New("a newer delivery is still in progress")
		}
		// Without a saved plan, retry will plan the current pairings.
		if len(places) == 0 {
			targets := job.Params[ParamDeliveryTargets]
			for _, b := range paired {
				if targets != "" && !slices.Contains(strings.Split(targets, ","), b.ID) {
					continue
				}
				places = append(places, store.DeploymentBinding{BindingID: b.ID, Key: (adapters.Binding{Kind: b.Kind, Params: b.Params}).Key()})
			}
		}
		if err := checkNewerPlaces(ctx, tx, dep, places); err != nil {
			return nil, fmt.Errorf("%w, so this delivery can no longer be retried", err)
		}
	}
	if openApply || job.CauseCode == causes.ServiceApplyUnknown {
		if len(undone) != 0 {
			return nil, errors.New("the previous selection was restored; preview a new delivery")
		}
		return nil, nil
	}
	if len(undone) > 0 {
		// What a rollback restored has to be bound again.
		if slices.ContainsFunc(undone, func(p store.DeploymentBinding) bool { return p.Factory != nil }) {
			return nil, errors.New("the device's factory certificate was restored; preview a new delivery to acknowledge replacing it")
		}
		for _, place := range undone {
			if _, err := tx.ExecContext(ctx, `UPDATE service_apply_journal SET state='superseded', decided_ms=?
				WHERE job_id=? AND binding_id=? AND state IN ('applied','confirmed')`, store.Ms(d.Clock.Now()), job.ID, place.BindingID); err != nil {
				return nil, err
			}
		}
		if err := markIn(ctx, tx, undone, store.BindPlanned); err != nil {
			return nil, err
		}
		steps = append(steps, stepBind, stepBindControl, stepApply, stepApplyControl)
	}
	return steps, d.updateIn(ctx, tx, dep.ID, func(x *store.Deployment) { x.State, x.LastError = StatePending, "" })
}

// Preview is a read-only look at what delivering a version would change.
type Preview struct {
	// OtherVersionObjects is for the administrator's read-only coverage
	// review, including when every planned place is already up to date.
	OtherVersionObjects           []string           `json:"-"`
	Plan                          adapters.Plan      `json:"plan"`
	Inventory                     adapters.Inventory `json:"inventory"`
	ObservedAt                    time.Time          `json:"observed_at,omitzero"`
	LossyRollbackAcknowledgements map[string]string  `json:"lossy_rollback_acknowledgements,omitempty"`
}

// Preview plans from live read-back or a stored host inspection.
func (d *Deployer) Preview(ctx context.Context, actor, consumerID, versionID string) (Preview, error) {
	ctx = remote.TrackCredentials(ctx)
	var out Preview
	dep := store.Deployment{ConsumerID: consumerID, VersionID: versionID}
	q := d.DB.SQL()
	ver, err := store.GetVersion(ctx, q, versionID)
	if err != nil {
		return out, err
	}
	if err := d.checkVersionRevoked(ctx, ver.ID); err != nil {
		return out, err
	}
	dep.CertificateID = ver.CertificateID
	s := subject{dep: dep, ver: ver}
	if s.cert, err = store.GetCertificate(ctx, q, ver.CertificateID); err != nil {
		return out, err
	}
	if s.ca, err = store.GetCAProfile(ctx, q, s.ver.IssuedBy(s.cert)); err != nil {
		return out, err
	}
	if s.consumer, err = store.GetConsumer(ctx, q, consumerID); err != nil {
		return out, err
	}
	if s.conn, err = store.GetConnectionProfile(ctx, q, s.consumer.ConnectionProfileID); err != nil {
		return out, err
	}
	if s.adapter, err = d.Adapters.Get(s.consumer.Adapter); err != nil {
		return out, err
	}
	if s.adapter.Manifest().Capabilities.AsyncExternalActor {
		if err := workerchan.CheckDeliveryMode(ctx, q, s.conn.ID); err != nil {
			return out, err
		}
	}
	if err := d.checkImportPlacement(ctx, s); err != nil {
		return out, err
	}
	bindings, wanted, err := d.pairing(ctx, s, "", "", true)
	if err != nil {
		return out, err
	}
	if err := d.allowed(ctx, s); err != nil {
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return out, causes.With(remote.Errorf(remote.Terminal, "%s", parked.Reason), parked.Code, parked.Evidence)
		}
		return out, err
	}
	if err := d.checkPairedServiceApply(ctx, s, bindings, ""); err != nil {
		return out, err
	}
	if err := d.waitForHost(ctx, s); err != nil {
		return out, err
	}
	req, err := s.request()
	if err != nil {
		return out, err
	}
	if req.Supersedes, err = d.supersedes(ctx, ver); err != nil {
		return out, err
	}
	if req.AlsoHere, err = alsoHere(ctx, q, s.cert.ID, s.conn.ID); err != nil {
		return out, err
	}
	t, err := d.target(ctx, s.conn.ID)
	inspector, fromInspection := s.adapter.(adapters.InspectionPreviewer)
	if err == nil {
		if fromInspection {
			out.Plan, out.Inventory, out.ObservedAt, err = inspector.PreviewFromInspection(ctx, t, req, wanted)
		} else {
			out.Inventory, err = s.adapter.Inventory(ctx, t)
		}
	}
	if s.adapter.Manifest().Connection != nil && s.conn.Environment == "production" {
		if auditErr := d.RecordFixedInventory(ctx, actor, s.conn.ID, out.Inventory, err); auditErr != nil {
			return out, auditErr
		}
	}
	if err == nil && !fromInspection {
		out.Plan, err = s.adapter.Plan(ctx, t, req, wanted)
	}
	if err == nil && out.Inventory.Review != nil {
		other := map[string]bool{}
		for _, fp := range req.Supersedes {
			if fp != "" && fp != req.Fingerprint {
				other[fp] = true
			}
		}
		for _, o := range out.Inventory.Objects {
			if o.Name != "" && o.Name != out.Plan.ObjectName && other[o.Fingerprint] {
				out.OtherVersionObjects = append(out.OtherVersionObjects, o.Name)
			}
		}
	}
	if _, atomic := s.adapter.(adapters.AtomicBindingAdapter); err == nil && atomic {
		var versions []store.Version
		versions, err = store.ListVersions(ctx, q, s.cert.ID)
		if err == nil {
			out.LossyRollbackAcknowledgements = d.atomicRollbackPlan(ctx, s, &out.Plan, versions, bindingIDs(bindings))
		}
	}
	if e, ok := remote.As(err); ok {
		switch e.Kind {
		case remote.Unauthorized:
			if rerr := d.reject(ctx, s.conn.ID, e); rerr != nil {
				return out, rerr
			}
		case remote.RateLimited:
			if perr := d.Pauses.PauseHost(ctx, e.Host, d.Clock.Now().Add(max(e.RetryAfter, time.Minute)), e.Error()); perr != nil {
				return out, perr
			}
		}
	}
	return out, err
}

// alsoHere are the kinds of the places of a certificate on one target.
func alsoHere(ctx context.Context, q store.Querier, certificateID, connectionID string) ([]string, error) {
	bindings, err := store.ListCertificateBindings(ctx, q, certificateID)
	var kinds []string
	for _, b := range bindings {
		if b.ConnectionProfileID == connectionID && !slices.Contains(kinds, b.Kind) {
			kinds = append(kinds, b.Kind)
		}
	}
	return kinds, err
}
