package httpapi

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type deliveryPair struct{ consumerID, certificateID string }

func (s *Server) newSnapshot(ctx context.Context) *snapshot {
	return &snapshot{
		scheduleOf:   lifecycle.Schedules(ctx, s.db()),
		now:          s.Service.Clock.Now(),
		certificates: map[string]store.Certificate{},
		consumers:    map[string]store.Consumer{},
		versions:     map[string][]store.Version{},
		configured:   map[deliveryPair][]store.Binding{},
		heads:        map[string]store.VersionHead{},
		cas:          map[string]store.CAProfile{},
		dnsNames:     map[string]string{},
	}
}

// addCertificate is called only after checking visibility.
func (sn *snapshot) addCertificate(ctx context.Context, q store.Querier, cert store.Certificate) error {
	versions, err := store.ListVersions(ctx, q, cert.ID)
	if err != nil {
		return err
	}
	sn.certificates[cert.ID] = cert
	sn.versions[cert.ID] = versions
	for _, v := range versions {
		if v.DeviceCheck == "" {
			sn.heads[cert.ID] = store.VersionHead{Version: v, Number: v.Number}
			break
		}
	}
	return nil
}

// certificateSnapshot keeps visible certificates in name order. Delivery
// counts use the same visible selection and version heads as the response.
func (s *Server) certificateSnapshot(ctx context.Context, q store.Querier, archived, includeBindingIDs bool) (*snapshot, []store.Certificate, error) {
	sn := s.newSnapshot(ctx)
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	certs = slices.DeleteFunc(certs, func(c store.Certificate) bool {
		return c.Archived && !archived || !authz.VisibleOwner(ctx, c.OwnerTeamID)
	})
	ids := make([]string, len(certs))
	for i, cert := range certs {
		ids[i] = cert.ID
	}
	if sn.heads, err = store.CertificateVersionHeads(ctx, q, ids); err != nil {
		return nil, nil, err
	}
	if sn.revoked, err = reports.RevokedFingerprints(ctx, q); err != nil {
		return nil, nil, err
	}
	versions := make(map[string]string, len(ids))
	for _, id := range ids {
		versions[id] = sn.heads[id].Version.ID
	}
	if sn.bindingCounts, err = reports.CountBindingsByCertificate(ctx, q, versions, includeBindingIDs, s.Service.Adapters); err != nil {
		return nil, nil, err
	}
	return sn, certs, s.loadCertificateFacts(ctx, sn, certs)
}

func (sn *snapshot) loadConsumerAlerts(ctx context.Context, q store.Querier) error {
	alerts, err := store.ListAlertsByState(ctx, q, "open")
	if err != nil {
		return err
	}
	sn.alerts = map[string]store.Alert{}
	for _, a := range alerts {
		if _, seen := sn.alerts[a.ObjectID]; seen || a.ObjectType != "consumer" {
			continue
		}
		if readable, err := lifecycle.AlertCertificateReadable(ctx, q, a); err != nil {
			return err
		} else if readable {
			a.Message = lifecycle.AlertMessage(a)
			sn.alerts[a.ObjectID] = a
		}
	}
	return nil
}

func (sn *snapshot) loadConsumers(ctx context.Context, q store.Querier, certificateID string) error {
	var consumers []store.Consumer
	var err error
	if certificateID == "" {
		consumers, err = store.ListDeliveryConsumers(ctx, q)
	} else {
		consumers, err = store.CertificateDeliveryConsumers(ctx, q, certificateID)
	}
	if err != nil {
		return err
	}
	for _, c := range consumers {
		if authz.VisibleOwner(ctx, c.OwnerTeamID) {
			sn.consumers[c.ID] = c
		}
	}
	return nil
}

// The CA plan needs the visible inventory, and the explicit fleet delivery
// history also what deleted certificates left behind. Neither needs to load all
// delivery plans into the snapshot.
func (s *Server) snapshotFrom(ctx context.Context, q store.Querier, list func(context.Context, store.Querier) ([]store.Certificate, error)) (*snapshot, error) {
	sn := s.newSnapshot(ctx)
	certs, err := list(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, cert := range certs {
		if authz.VisibleOwner(ctx, cert.OwnerTeamID) {
			if err := sn.addCertificate(ctx, q, cert); err != nil {
				return nil, err
			}
		}
	}
	if sn.revoked, err = reports.RevokedFingerprints(ctx, q); err != nil {
		return nil, err
	}
	return sn, sn.loadConsumers(ctx, q, "")
}

func (s *Server) consumerSnapshot(ctx context.Context, bindings []store.Binding) (*snapshot, error) {
	sn := s.newSnapshot(ctx)
	q := s.db()
	for _, b := range bindings {
		if _, ok := sn.certificates[b.CertificateID]; ok {
			continue
		}
		cert, err := store.GetCertificate(ctx, q, b.CertificateID)
		if err != nil {
			return nil, err
		}
		if authz.VisibleOwner(ctx, cert.OwnerTeamID) {
			if err := sn.addCertificate(ctx, q, cert); err != nil {
				return nil, err
			}
		}
	}
	var err error
	if sn.revoked, err = reports.RevokedFingerprints(ctx, q); err != nil {
		return nil, err
	}
	if sn.acmeHolds, err = store.ACMERevocations(ctx, q); err != nil {
		return nil, err
	}
	return sn, sn.loadConsumerAlerts(ctx, q)
}

type alertDelivery struct {
	deployment store.Deployment
	places     []store.DeploymentBinding
	consumer   store.Consumer
	// What follows a failed delivery, and how urgent that makes its alert.
	redelivery *redeliveryView
	urgency    string
}

func (s *Server) deliveryOwners(ctx context.Context, d store.Deployment) (store.Certificate, store.Consumer, error) {
	cert, err := store.GetCertificate(ctx, s.db(), d.CertificateID)
	if err != nil {
		return store.Certificate{}, store.Consumer{}, err
	}
	consumer, err := store.GetDeliveryConsumer(ctx, s.db(), d.ConsumerID)
	if err != nil {
		return store.Certificate{}, store.Consumer{}, err
	}
	if !authz.VisibleOwner(ctx, cert.OwnerTeamID) || !authz.VisibleOwner(ctx, consumer.OwnerTeamID) {
		return store.Certificate{}, store.Consumer{}, store.ErrNotFound
	}
	return cert, consumer, nil
}

// Only two alert conditions use delivery evidence. A visible consumer alone
// does not grant access to evidence about another team's certificate.
func (s *Server) alertEvidence(ctx context.Context, a store.Alert) (*alertDelivery, error) {
	kind, certID, _ := strings.Cut(a.Condition, ":")
	if kind != "deploy_failed" && kind != "not_serving" {
		return nil, nil
	}
	excluded := ""
	if kind == "not_serving" {
		excluded = deploy.ModeImport
	}
	d, err := store.LatestPairDeployment(ctx, s.db(), a.ObjectID, certID, excluded)
	var consumer store.Consumer
	if err == nil {
		if authz.VisibleOwner(ctx, "") {
			consumer, err = store.GetDeliveryConsumer(ctx, s.db(), d.ConsumerID)
		} else {
			_, consumer, err = s.deliveryOwners(ctx, d)
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if kind == "deploy_failed" && a.State == "open" && (d.State == deploy.StateSucceeded || d.State == deploy.StateRolledBack ||
		d.SeparatedFrom != "" && d.State != deploy.StateNeedsAttention && d.State != deploy.StateFailed) {
		// Completing a partial delivery can leave a sibling failure open.
		id, _, err := store.UnresolvedDeliveryFailure(ctx, s.db(), d.ConsumerID, d.CertificateID)
		if err != nil {
			return nil, err
		}
		if id != "" {
			d, err = store.GetDeployment(ctx, s.db(), id)
			if err != nil {
				return nil, err
			}
		}
	}
	var places []store.DeploymentBinding
	if kind == "not_serving" && a.State == "open" {
		places, err = deploy.CurrentAlertPlaces(ctx, s.db(), d.ConsumerID, d.CertificateID)
	} else {
		places, err = store.ListDeploymentBindings(ctx, s.db(), d.ID)
	}
	if err != nil {
		return nil, err
	}
	// Older plans may list listeners that cannot prove this selection.
	// Use the same policy for rollback and serving alerts as for delivery detail.
	deploy.ApplyProbePolicy(s.Service.Adapters, consumer.Adapter, places)
	return &alertDelivery{deployment: d, places: places, consumer: consumer}, nil
}

// profileKeys is the evidence that names the object of a rejected credential or a changed device.
var profileKeys = map[string]string{"connection_profile": "connectionProfile", "dns_profile": "dnsProfile", "ca_profile": "caProfile"}

func (s *Server) describeAlert(ctx context.Context, a store.Alert, scheduleOf lifecycle.ScheduleReader) (*causeView, string, notify.Explanation, error) {
	deliveries, err := s.alertDeliveries(ctx, []store.Alert{a}, scheduleOf)
	if err != nil {
		return nil, "", notify.Explanation{}, err
	}
	return s.describeAlertWith(ctx, deliveries[0], a, false)
}

// describeAlertWith is describeAlert with the evidence from alertDeliveries.
func (s *Server) describeAlertWith(ctx context.Context, evidence *alertDelivery, a store.Alert, manage bool) (*causeView, string, notify.Explanation, error) {
	cv, severity, title := s.alertCause(ctx, evidence, a)
	words, err := s.Service.Notifications.Explain(ctx, s.db(), a)
	if err != nil {
		return nil, "", words, err
	}
	words.Title = title
	if a.ObjectType == "certificate" && words.Page == "settings/secret-stores" && (!manage || !authz.VisibleOwner(ctx, "")) {
		words.Page, words.PageName = "certificates/"+a.ObjectID, "certificate"
		words.NextStep = notify.StoreHandoff
	} else if a.ObjectType == "certificate" && strings.HasPrefix(words.Page, "settings/") && !authz.VisibleOwner(ctx, "") {
		// Team access opens no settings page.
		words.Page, words.PageName = "certificates/"+a.ObjectID, "certificate"
		words.NextStep = notify.AskAdministrator + words.NextStep
	}
	if slices.Contains(cause.HeldServices(), cv.Code) {
		policy, err := store.GetPolicy(ctx, s.db())
		if err != nil {
			return nil, "", words, err
		}
		words.NextStep = cause.HeldNext(policy.ContinueHeld)
	}
	kind, _, _ := strings.Cut(a.Condition, ":")
	if kind == cause.IssuanceFailed && cv.Code == kind && a.State == "open" && cv.Summary != words.Summary {
		// Keep the original step error on the alert. The console shows it
		// under Details instead of using it as the headline.
		cv.Summary = words.Summary
		delete(cv.Evidence, "detail")
	}
	if key := profileKeys[a.ObjectType]; key != "" && words.ObjectName != "" &&
		(cv.Code == cause.CredentialRejected || cv.Code == cause.DeviceIdentityChanged) {
		cv.Evidence[key] = words.ObjectName
		cv.Summary = cause.Sentence(cause.Cause{Code: cv.Code, Evidence: cv.Evidence}, false)
	}
	// A more specific cause has its own next step in the console.
	if cv.Code == kind || kind == deploy.ConditionDeviceIdentity {
		cv.NextStep, cv.Page, cv.PageName = words.NextStep, words.Page, words.PageName
	}
	return cv, severity, words, nil
}

// alertPlace is the one service on a host that an open alert about delivery d is
// about, nil for several or for a target without an agent. Who may not use the
// connection learns nothing about the host.
func (s *Server) alertPlace(ctx context.Context, a store.Alert, d *alertDelivery) (*alertPlace, error) {
	if a.State != "open" || d == nil || !strings.HasPrefix(a.Condition, deploy.ConditionFailed) {
		return nil, nil
	}
	open, err := store.OpenPlaces(ctx, s.db(), d.deployment.ID)
	if err != nil || len(open) != 1 {
		return nil, err
	}
	place := &alertPlace{DeliveryID: d.deployment.ID, Kind: open[0].Kind, Params: open[0].Params}
	if !authz.VisibleOwner(ctx, "") {
		consumer, err := store.GetConsumer(ctx, s.db(), d.deployment.ConsumerID)
		if err != nil {
			return nil, err
		}
		if err := authz.CheckTeamConnection(ctx, s.db(), consumer.OwnerTeamID, consumer.ConnectionProfileID); errors.Is(err, authz.ErrRole) {
			return place, nil
		} else if err != nil {
			return nil, err
		}
	}
	place.HostID, place.Hostname = open[0].HostID, open[0].Hostname
	return place, nil
}

// Called only for a visible binding. The newest attempt may be unplanned.
func (s *Server) latestDeliveryView(ctx context.Context, sn *snapshot, b store.Binding, cache map[string]*deploymentView) (*deploymentView, error) {
	d, err := store.LatestBindingAttempt(ctx, s.db(), b, "")
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prior := cache[d.ID]; prior != nil {
		return prior, nil
	}
	places, err := store.ListDeploymentBindings(ctx, s.db(), d.ID)
	if err != nil {
		return nil, err
	}
	observations, err := store.DeploymentViewObservations(ctx, s.db(), []string{d.ID})
	if err != nil {
		return nil, err
	}
	v, err := s.deploymentView(ctx, sn, d, places, observations)
	if err != nil {
		return nil, err
	}
	cache[d.ID] = &v
	return &v, nil
}

// Select independently per binding. A newer delivery may only have planned a
// sibling binding or imported a key without changing the listener.
func currentBindingPlace(ctx context.Context, q store.Querier, b store.Binding) (store.Deployment, store.DeploymentBinding, bool, error) {
	d, err := store.BindingPlanDeployment(ctx, q, b, deploy.ModeImport)
	if errors.Is(err, store.ErrNotFound) {
		return store.Deployment{}, store.DeploymentBinding{}, false, nil
	}
	if err != nil {
		return store.Deployment{}, store.DeploymentBinding{}, false, err
	}
	return deploy.CurrentPlace([]store.Deployment{d}, b.ConsumerID, b.CertificateID, b.ID, func(id string) ([]store.DeploymentBinding, error) { return store.ListDeploymentBindings(ctx, q, id) })
}

// Only explicit history responses enumerate attempts. Batch their visible
// plans and latest endpoint readings, keeping temporary memory bounded.
func (s *Server) deploymentViews(ctx context.Context, sn *snapshot, all []store.Deployment) ([]deploymentView, error) {
	visible := slices.DeleteFunc(all, func(d store.Deployment) bool {
		_, cert := sn.certificates[d.CertificateID]
		_, consumer := sn.consumers[d.ConsumerID]
		return !cert || !consumer
	})
	out := make([]deploymentView, 0, len(visible))
	for batch := range slices.Chunk(visible, 256) {
		ids := make([]string, len(batch))
		for i, d := range batch {
			ids[i] = d.ID
		}
		plans, err := store.DeploymentViewPlaces(ctx, s.db(), ids)
		if err != nil {
			return nil, err
		}
		places := map[string][]store.DeploymentBinding{}
		for _, p := range plans {
			places[p.DeploymentID] = append(places[p.DeploymentID], p)
		}
		probes, err := store.DeploymentViewObservations(ctx, s.db(), ids)
		if err != nil {
			return nil, err
		}
		observations := map[string][]store.Observation{}
		for _, o := range probes {
			observations[o.DeploymentID] = append(observations[o.DeploymentID], o)
		}
		for _, d := range batch {
			v, err := s.deploymentView(ctx, sn, d, places[d.ID], observations[d.ID])
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
	}
	return out, nil
}
