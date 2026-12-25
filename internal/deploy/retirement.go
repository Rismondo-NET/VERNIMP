package deploy

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net"
	"slices"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const KindRetire = "retire_import"

type Retirement struct{ D *Deployer }

func retirementHold() error {
	return &engine.Parked{Reason: "Keep this import. Check the cleanup policy, current bindings, live endpoints and rollback copy before retrying."}
}

func RetirementScope(ctx context.Context, q store.Querier, id string) (approval.Scope, error) {
	var sc approval.Scope
	dep, err := store.GetDeployment(ctx, q, id)
	if err != nil {
		return sc, err
	}
	c, err := store.GetCertificate(ctx, q, dep.CertificateID)
	if err != nil {
		return sc, err
	}
	cn, err := store.GetConsumer(ctx, q, dep.ConsumerID)
	if err != nil {
		return sc, err
	}
	return approval.Scope{Action: approval.ActionRetireImport, Deployment: id, Certificate: c.ID, Version: dep.VersionID, CAProfile: c.CAProfileID, TemplateVersionID: c.TemplateVersionID, Consumer: cn.ID, Connection: cn.ConnectionProfileID, DNSProfiles: c.DNSProfileIDs}, nil
}

// RetirementJobScope ties the receipt named for approval to the deployment
// and connection the job will actually use, including on a manual retry.
func RetirementJobScope(ctx context.Context, q store.Querier, j engine.Job) (approval.Scope, error) {
	if j.Kind != KindRetire || j.Params["action"] != approval.ActionRetireImport ||
		j.SubjectType != "deployment" || j.SubjectID == "" || j.SubjectID != j.Params[ParamDeployment] {
		return approval.Scope{}, retirementHold()
	}
	sc, err := RetirementScope(ctx, q, j.SubjectID)
	if err != nil {
		return approval.Scope{}, err
	}
	if sc.Connection != j.Params["connection"] {
		return approval.Scope{}, retirementHold()
	}
	return sc, nil
}

// Schedule admits at most one retirement per pass. The original, confirmed
// creation receipt is the idempotency key. A later re-import gets a new one.
func (r Retirement) Schedule(ctx context.Context) error {
	d := r.D
	q := d.DB.SQL()
	var enabled bool
	if err := q.QueryRowContext(ctx, "SELECT cleanup_enabled FROM policy WHERE id=1").Scan(&enabled); err != nil || !enabled {
		return err
	}
	report, err := retention.Candidates(ctx, q, d.Clock.Now(), d.Adapters)
	if err != nil {
		return err
	}
	var failures []error
	for _, i := range report.Items {
		if i.ReceiptID == "" || i.JobID != "" || i.State != "review" {
			continue
		}
		a, err := d.Adapters.Get(i.Adapter)
		if err != nil {
			continue
		}
		if _, ok := a.(adapters.ImportRetirer); !ok {
			continue
		}
		sc, err := RetirementScope(ctx, q, i.ReceiptID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		// Starts decides. This only queues nothing that could not start.
		if wait, err := r.inPeriod(ctx, q, sc.Consumer); err != nil || wait != nil {
			failures = append(failures, err)
			continue
		}
		p, err := store.GetConnectionProfile(ctx, q, sc.Connection)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if p.DeviceIdentity == "" || p.Status == store.StatusCredentialRejected {
			continue
		}
		need, err := d.Approvals.Need(ctx, q, sc)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if need.Required != "none" && need.Covering == nil {
			continue
		}
		spec := engine.JobSpec{Kind: KindRetire, SubjectType: "deployment", SubjectID: i.ReceiptID, LockKey: LockKey(p),
			IdempotencyKey: KindRetire + ":" + i.ReceiptID, Actor: "system", Params: map[string]string{
				ParamDeployment: i.ReceiptID, "action": approval.ActionRetireImport, "connection": p.ID, "identity": p.DeviceIdentity, "latest": i.LatestID,
			}, Admit: func(ctx context.Context, tx *sql.Tx, id string) (string, error) {
				return d.Approvals.Admit(ctx, tx, sc, "system", id)
			}}
		_, _, err = d.Jobs.Submit(ctx, spec)
		var required *approval.RequiredError
		if errors.As(err, &required) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		break
	}
	return errors.Join(failures...)
}

// Starts implements the engine's question before an intent. Nobody asked for this
// change now, so none starts in a blackout period.
func (r Retirement) Starts(ctx context.Context, tx *sql.Tx, j engine.Job) (wait, err error) {
	if started, err := engine.Started(ctx, tx, j.ID); err != nil || started {
		return nil, err
	}
	dep, err := store.GetDeployment(ctx, tx, j.Params[ParamDeployment])
	if err != nil {
		return nil, err
	}
	return r.inPeriod(ctx, tx, dep.ConsumerID)
}

func (r Retirement) inPeriod(ctx context.Context, q store.Querier, consumer string) (wait, err error) {
	now := r.D.Clock.Now()
	c, err := store.GetConsumer(ctx, q, consumer)
	p := c.BlackoutAt(now, workerchan.LeaseDuration)
	if err != nil || p == nil {
		return nil, err
	}
	return engine.Yielding(waitUntil(p.Ends, now, p, map[string]any{"removal": true}, false)), nil
}

// Independent lets every later job pass a removal that waits for the end of a
// period. It has touched nothing, and its gate checks everything again.
func (r Retirement) Independent(_ context.Context, waiting, _ engine.Job) (bool, error) {
	return waiting.Yielded, nil
}

func (r Retirement) Gate(ctx context.Context, j engine.Job, _ string) error {
	return r.gate(ctx, j, false)
}

func (r Retirement) gate(ctx context.Context, j engine.Job, requireFresh bool, checked ...subject) error {
	d := r.D
	q := d.DB.SQL()
	locked, err := backup.Quarantined(ctx, q)
	if err != nil {
		return err
	}
	if locked {
		return retirementHold()
	}
	s, err := d.load(ctx, j)
	if err != nil {
		return err
	}
	if s.consumer.Paused || s.cert.Paused || s.conn.ID != j.Params["connection"] || s.conn.DeviceIdentity == "" || s.conn.DeviceIdentity != j.Params["identity"] || j.LockKey != LockKey(s.conn) || s.conn.Adapter != s.consumer.Adapter {
		return retirementHold()
	}
	if err = d.allowed(ctx, s); err != nil {
		return err
	}
	sc, err := RetirementJobScope(ctx, q, j)
	if err != nil {
		return err
	}
	if err = d.Approvals.Gate(ctx, j, sc); err != nil {
		return err
	}
	// Older evidence can start a recheck, but must never pass the adapter's
	// last gate immediately before removal.
	started := d.Clock.Now()
	var report retention.Report
	if requireFresh {
		report, err = r.finalReport(ctx, s, checked)
	} else {
		report, err = retention.Candidates(ctx, q, started, d.Adapters)
	}
	if err != nil {
		return err
	}
	if !report.Automatic {
		return retirementHold()
	}
	var current, rollback int
	for _, i := range report.Items {
		if i.ConsumerID != s.consumer.ID || i.CertificateID != s.cert.ID || (i.State != "current" && i.State != "rollback") {
			continue
		}
		v, err := store.GetVersion(ctx, q, i.VersionID)
		if err != nil {
			return err
		}
		if v.Fingerprint != i.Fingerprint || v.NotBefore.After(started) || !v.NotAfter.After(d.Clock.Now()) {
			return retirementHold()
		}
		if err := d.checkVersionRevoked(ctx, v.ID); err != nil {
			return err
		}
		if revoked, err := store.IsFingerprintRevoked(ctx, q, v.Fingerprint); err != nil {
			return err
		} else if revoked {
			return retirementHold()
		}
		if i.State == "current" {
			for _, peer := range i.PeerChecks {
				if err := r.peerAuthority(ctx, q, s, peer.ConsumerID, i.VersionID); err != nil {
					return err
				}
			}
			current++
		} else {
			rollback++
		}
	}
	if current != 1 || rollback == 0 {
		return retirementHold()
	}
	for _, delivery := range checked {
		if !slices.ContainsFunc(report.Items, func(i retention.Item) bool {
			return i.ConsumerID == delivery.consumer.ID && i.CertificateID == s.cert.ID && i.State == "current" &&
				i.LatestID == delivery.dep.ID && i.VersionID == delivery.ver.ID && i.Fingerprint == delivery.ver.Fingerprint && i.ObjectName == delivery.dep.ObjectName
		}) {
			return retirementHold()
		}
	}
	for _, i := range report.Items {
		if i.ReceiptID == s.dep.ID && i.LatestID == j.Params["latest"] && i.JobID == j.ID && i.State == "review" && i.Ownership == "created" && i.ObjectName == s.dep.ObjectName && i.Fingerprint == s.ver.Fingerprint {
			return nil
		}
	}
	return retirementHold()
}

// An endpoint edit changes both the pairing and the saved delivery. Use the
// store's immediate transaction so an edit cannot commit between checking
// those plans and reading the evidence. Release it before any external call.
func (r Retirement) finalReport(ctx context.Context, old subject, checked []subject) (retention.Report, error) {
	if len(checked) == 0 {
		return retention.Report{}, retirementHold()
	}
	tx, err := r.D.DB.SQL().BeginTx(ctx, nil)
	if err != nil {
		return retention.Report{}, err
	}
	defer tx.Rollback()
	for _, delivery := range checked {
		places, err := store.ListDeploymentBindings(ctx, tx, delivery.dep.ID)
		if err != nil {
			return retention.Report{}, err
		}
		// Read-back changes the observation time. The places and endpoints
		// must still be exactly those that were probed under the device lock.
		if !slices.EqualFunc(places, delivery.places, func(a, b store.DeploymentBinding) bool {
			return a.BindingID == b.BindingID && a.Key == b.Key && a.Kind == b.Kind &&
				maps.Equal(a.Params, b.Params) && slices.Equal(a.Endpoints, b.Endpoints)
		}) {
			return retention.Report{}, retirementHold()
		}
		delivery.places = places
		if err := r.checkPlan(ctx, tx, old, delivery); err != nil {
			return retention.Report{}, err
		}
	}
	return retention.Read(ctx, tx, r.D.Clock.Now(), r.D.Adapters)
}

func (r Retirement) Steps(engine.Job) []engine.Step {
	hosts := func(ctx context.Context, j engine.Job) ([]string, error) {
		p, err := store.GetConnectionProfile(ctx, r.D.DB.SQL(), j.Params["connection"])
		if err != nil {
			return nil, err
		}
		return []string{net.JoinHostPort(p.Host, strconv.Itoa(p.Port))}, nil
	}
	return []engine.Step{
		{Name: "retire_import", Do: r.retire, Reconcile: r.reconcile, Hosts: hosts},
		{Name: "confirm_retirement", Hosts: hosts, Do: func(ctx context.Context, j engine.Job) error {
			absent, err := r.reconcile(ctx, j)
			if err != nil {
				return err
			}
			if !absent {
				return retirementHold()
			}
			return nil
		}},
	}
}

func (r Retirement) reconcile(ctx context.Context, j engine.Job) (bool, error) {
	s, err := r.D.load(ctx, j)
	if err != nil {
		return false, err
	}
	a, ok := s.adapter.(adapters.ImportRetirer)
	if !ok || s.consumer.Paused || s.conn.ID != j.Params["connection"] || s.conn.DeviceIdentity != j.Params["identity"] {
		return false, retirementHold()
	}
	held, err := backup.Quarantined(ctx, r.D.DB.SQL())
	if err != nil {
		return false, err
	}
	if held {
		return false, retirementHold()
	}
	t, err := r.D.target(ctx, s.conn.ID)
	if err != nil {
		return false, err
	}
	// A confirmed present object allows another attempt. Keep the probes in
	// retire so they also run again after recovery, under the device lock.
	return a.ImportAbsent(ctx, t, s.dep.ObjectName, s.ver.Fingerprint)
}

func (r Retirement) retire(ctx context.Context, j engine.Job) error {
	d := r.D
	s, err := d.load(ctx, j)
	if err != nil {
		return err
	}
	a, ok := s.adapter.(adapters.ImportRetirer)
	if !ok {
		return retirementHold()
	}
	t, err := d.target(ctx, s.conn.ID)
	if err != nil {
		return err
	}
	checked, err := r.verifyReplacement(ctx, s, t)
	if err != nil {
		return err
	}
	return a.RetireImport(ctx, t, s.dep.ObjectName, s.ver.Fingerprint, func() error { return r.gate(ctx, j, true, checked...) })
}

// Re-read all currently configured places, verify the retained fallback is
// still installed, and observe every named endpoint with server-side TLS.
func (r Retirement) verifyReplacement(ctx context.Context, old subject, t adapters.Target) ([]subject, error) {
	d := r.D
	report, err := retention.Candidates(ctx, d.DB.SQL(), d.Clock.Now(), d.Adapters)
	if err != nil {
		return nil, err
	}
	var checked []subject
	var current, rollback int
	for _, i := range report.Items {
		if i.ConsumerID != old.consumer.ID || i.CertificateID != old.cert.ID {
			continue
		}
		switch i.State {
		case "rollback":
			rollback++
			b, err := old.adapter.ReadBack(ctx, t, i.ObjectName, nil)
			if err != nil {
				return nil, err
			}
			if !b.ObjectExists || b.ObjectKeyMissing || b.ObjectFingerprint != i.Fingerprint || i.Fingerprint == old.ver.Fingerprint {
				return nil, retirementHold()
			}
			// The kept copy is what a rollback would select. It counts only
			// together with the intermediates that clients need.
			kept, err := store.GetVersion(ctx, d.DB.SQL(), i.VersionID)
			if err != nil {
				return nil, err
			}
			req, err := requestVersion(kept)
			if err != nil {
				return nil, retirementHold()
			}
			if whole, err := old.adapter.ChainPresent(ctx, t, req); err != nil {
				return nil, err
			} else if !whole {
				return nil, retirementHold()
			}
		case "current":
			current++
			deliveries := []retention.PeerCheck{{ConsumerID: i.ConsumerID, DeploymentID: i.LatestID}}
			for _, check := range append(deliveries, i.PeerChecks...) {
				s, err := d.load(ctx, engine.Job{Params: map[string]string{ParamDeployment: check.DeploymentID}})
				if err != nil {
					return nil, err
				}
				if s.consumer.ID != check.ConsumerID || s.cert.ID != old.cert.ID || s.ver.CertificateID != old.cert.ID ||
					s.ver.ID != i.VersionID || s.ver.Fingerprint != i.Fingerprint || s.dep.ObjectName != i.ObjectName ||
					s.ver.Fingerprint == old.ver.Fingerprint || !s.ver.NotAfter.After(d.Clock.Now()) ||
					s.dep.State != StateSucceeded || s.dep.Mode != "deploy" || s.dep.SupersededBy != "" {
					return nil, retirementHold()
				}
				if err := r.checkPlan(ctx, d.DB.SQL(), old, s); err != nil {
					return nil, err
				}
				if err := r.observeCurrent(ctx, old, s, t); err != nil {
					return nil, err
				}
				checked = append(checked, s)
			}
		}
	}
	if current != 1 || rollback == 0 {
		return nil, retirementHold()
	}
	return checked, nil
}

// Classify both consumers without modifying the scope admitted for removal.
// The owner's approval cannot authorize additional production work.
func (r Retirement) peerAuthority(ctx context.Context, q store.Querier, old subject, peer, version string) error {
	consumer, err := store.GetConsumer(ctx, q, peer)
	if err != nil {
		return err
	}
	if consumer.Paused || consumer.ConnectionProfileID != old.conn.ID || consumer.Adapter != old.conn.Adapter {
		return retirementHold()
	}
	scope, err := RetirementScope(ctx, q, old.dep.ID)
	if err != nil {
		return err
	}
	scope.Consumers = []string{peer}
	scope, err = r.D.Approvals.ManualDeliveryScope(ctx, q, scope, version)
	if err != nil {
		return err
	}
	production, err := approval.ProductionObjects(ctx, q, scope)
	if err != nil {
		return err
	}
	if len(production) != 0 {
		return &engine.Parked{Reason: "The removal approval cannot refresh consumer " + peer + " because the recheck involves production. Confirm the shared current version through a separately approved delivery to that consumer, then retry cleanup."}
	}
	if scope.RequireSingleUse {
		return &engine.Parked{Reason: "Check the manually supplied certificate's trust and obtain separate delivery approval for consumer " + peer + " before retrying cleanup."}
	}
	return nil
}

// Check the saved plan against today's pairings before contact and again
// at the removal gate. A peer can use only the very same management target.
func (r Retirement) checkPlan(ctx context.Context, q store.Querier, old, s subject) error {
	if s.consumer.Paused || s.cert.Paused || s.consumer.Adapter != old.conn.Adapter || s.conn.Adapter != old.conn.Adapter ||
		s.conn.ID != old.conn.ID || s.conn.DeviceIdentity != old.conn.DeviceIdentity || s.conn.Host != old.conn.Host || s.conn.Port != old.conn.Port {
		return retirementHold()
	}
	peer := s.consumer.ID != old.consumer.ID
	if peer {
		if err := r.peerAuthority(ctx, q, old, s.consumer.ID, s.ver.ID); err != nil {
			return err
		}
	}
	bindings, err := store.ListBindings(ctx, q, s.consumer.ID, s.cert.ID)
	if err != nil {
		return err
	}
	if len(bindings) != len(s.places) || len(bindings) == 0 {
		return retirementHold()
	}
	for _, p := range s.places {
		k, ok := old.adapter.Manifest().KindAt(p.Kind, p.Params)
		if !ok || p.SupersededBy != "" || p.Key != selection(p).Key() || p.ConfiguredFP != s.ver.Fingerprint ||
			!isPaired(p, bindings) || slices.ContainsFunc(bindings, func(b store.Binding) bool { return b.ConnectionProfileID != old.conn.ID }) {
			return retirementHold()
		}
		if peer && (k.PublicEndpoint || k.EndpointFromTarget || p.State != store.BindVerified || len(p.Endpoints) == 0 ||
			net.ParseIP(old.conn.Host) == nil || slices.ContainsFunc(p.Endpoints, func(ep store.Endpoint) bool { return ep.Host != old.conn.Host })) {
			return &engine.Parked{Reason: "Cleanup can recheck a shared listener only at the connection's exact IP address. Confirm the other consumer's selection and live endpoints through its own delivery, then retry cleanup."}
		}
	}
	return nil
}

// isPaired reports whether a planned place is still one of these bindings.
func isPaired(p store.DeploymentBinding, bindings []store.Binding) bool {
	return slices.ContainsFunc(bindings, func(b store.Binding) bool {
		return b.ID == p.BindingID && b.Kind == p.Kind && maps.Equal(b.Params, p.Params) && slices.Equal(b.Endpoints, p.Endpoints)
	})
}

func (r Retirement) observeCurrent(ctx context.Context, old, s subject, t adapters.Target) error {
	d := r.D
	back, err := old.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(s.places))
	if err != nil {
		return err
	}
	if !back.ObjectExists || back.ObjectFingerprint != s.ver.Fingerprint {
		return retirementHold()
	}
	for _, p := range s.places {
		if !back.Selects(p.Key, s.dep.ObjectName) || back.Fingerprints[p.Key] != s.ver.Fingerprint ||
			(s.consumer.ID != old.consumer.ID && len(back.Bindings[p.Key]) != 1) {
			return retirementHold()
		}
	}
	if err := d.recordConfigured(ctx, s.dep.ID, s.places, back); err != nil {
		return err
	}
	seen := 0
	healthy := true
	for _, p := range s.places {
		k, _ := old.adapter.Manifest().KindAt(p.Kind, p.Params)
		for _, ep := range p.Endpoints {
			live := d.probe(ctx, s, ep, s.ver.Fingerprint, k, p.Params)
			if _, err := d.record(ctx, s, p.BindingID, ep, live, "deploy", s.ver.Fingerprint); err != nil {
				return err
			}
			if live.Error != "" || !live.FingerprintMatch || !live.NameMatch || live.ChainResult != tlsprobe.ChainOK {
				healthy = false
			}
			seen++
		}
	}
	if err := d.SettleAlerts(ctx, s.dep.ID, true); err != nil {
		return err
	}
	if seen == 0 || !healthy {
		return retirementHold()
	}
	return nil
}

func (r Retirement) Rejected(ctx context.Context, j engine.Job, _ string, e *remote.Error) error {
	return r.D.reject(ctx, j.Params["connection"], e)
}
func (r Retirement) Finished(context.Context, engine.Job, string, error) error       { return nil }
func (r Retirement) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) { return nil, nil }
