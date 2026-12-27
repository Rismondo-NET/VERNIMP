package lifecycle

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// BindingSwitchReview contains public identities only. Keep the two scopes
// separate: removing a pairing changes one, adding a pairing excludes it
// from the other. The review itself grants no permission.
type BindingSwitchReview struct {
	BindingReview     string               `json:"bindingReview"`
	BindingID         string               `json:"bindingId"`
	FromCertificateID string               `json:"fromCertificateId"`
	CertificateID     string               `json:"certificateId"`
	VersionID         string               `json:"versionId"`
	Fingerprint       string               `json:"fingerprint"`
	Previous          *approval.PriorGrant `json:"previous,omitempty"`
	Destination       *approval.PriorGrant `json:"destination,omitempty"`
	OtherBindings     int                  `json:"otherBindings"`
	// Window is the maintenance window that applies to the place afterwards,
	// when the switch changes it.
	Window      *SwitchWindow `json:"window,omitempty"`
	ReviewToken string        `json:"reviewToken"`
}

// SwitchWindow is the window of a place after a switch. System says that it is
// the one of the system. Days "off" lets deliveries start at any time.
type SwitchWindow struct {
	System bool `json:"system"`
	DeliveryWindow
}

func switchWindow(rule Schedule) *SwitchWindow {
	if !rule.Own() {
		return &SwitchWindow{System: true, DeliveryWindow: SystemWindow(rule.c)}
	}
	w, ok := storedWindow(rule.own)
	if !ok {
		w = DeliveryWindow{}
	}
	return &SwitchWindow{DeliveryWindow: w}
}

func (a Acting) PreviewBindingSwitch(ctx context.Context, consumerID, bindingID, certificateID string) (BindingSwitchReview, error) {
	return a.bindingSwitch(ctx, consumerID, bindingID, certificateID, "", false)
}

func (a Acting) SwitchBinding(ctx context.Context, consumerID, bindingID, certificateID, review string) (BindingSwitchReview, error) {
	return a.bindingSwitch(ctx, consumerID, bindingID, certificateID, review, true)
}

func (a Acting) bindingSwitch(ctx context.Context, consumerID, bindingID, certificateID, review string, apply bool) (BindingSwitchReview, error) {
	var out BindingSwitchReview
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	if approval.IsMCP(ctx) {
		return out, authz.ErrRole
	}
	s := a.s
	consumer, b, kind, err := s.placedBinding(ctx, consumerID, bindingID)
	if err != nil {
		return out, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return out, err
	}
	if adapter.Manifest().Capabilities.InProcess || kind.CertificateStore {
		return out, conflictf("use the dedicated console or certificate store workflow for this binding")
	}
	if b.CertificateID == certificateID || certificateID == "" {
		return out, invalid("choose another issued certificate")
	}
	if err := requireGlobalAdministrator(ctx, s.DB.SQL(), a.who.ID); err != nil {
		return out, err
	}
	if err := allowPairing(ctx, s.DB.SQL(), certificateID); err != nil {
		return out, err
	}
	place := adapters.Binding{Kind: b.Kind, Params: b.Params}
	if err := adapter.CheckBinding(place); err != nil {
		return out, invalid("%v", err)
	}
	// This adapter check consults host inventory through the worker channel.
	// Do it outside the transaction, then pin the destination inside it.
	if checker, ok := adapter.(adapters.TargetBindingCheck); ok {
		target := adapters.Target{ConnectionID: consumer.ConnectionProfileID}
		if s.Workers != nil {
			target.External = s.Workers
		}
		if err := checker.CheckTargetBinding(ctx, target, place); err != nil {
			return out, conflictf("%v", err)
		}
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		current, err := store.GetConsumer(ctx, tx, consumerID)
		if err != nil {
			return err
		}
		live, err := consumerBinding(ctx, tx, consumerID, bindingID)
		if err != nil {
			return err
		}
		if current.ConnectionProfileID != consumer.ConnectionProfileID || current.ConnectionProfileID != live.ConnectionProfileID || current.Adapter != consumer.Adapter || deploy.BindingReview(live) != deploy.BindingReview(b) {
			return conflictf("the destination changed. Review the binding again")
		}
		from, err := store.GetCertificate(ctx, tx, b.CertificateID)
		if err != nil {
			return err
		}
		to, err := store.GetCertificate(ctx, tx, certificateID)
		if err != nil {
			return err
		}
		if err := allowPairing(ctx, tx, to.ID); err != nil {
			return err
		}
		if to.Archived || to.Paused || current.Paused {
			return conflictf("restore and resume the destination certificate and consumer before switching")
		}
		if to.Environment != current.Environment {
			return conflictf("choose a certificate in the consumer’s environment")
		}
		ca, err := store.GetCAProfile(ctx, tx, to.CAProfileID)
		if err != nil {
			return err
		}
		if err := s.Environments.CheckCAProfile(ctx, tx, ca); err != nil {
			return err
		}
		v, err := store.LatestVersion(ctx, tx, to.ID)
		if errors.Is(err, store.ErrNotFound) {
			return invalid("issue the replacement certificate before switching")
		}
		if err != nil {
			return err
		}
		if kind.ReadBackOnly && len(b.Endpoints) != 0 || len(b.Endpoints) == 0 && !kind.EndpointFromTarget && !kind.ReadBackOnly && !kind.EndpointOptional {
			return conflictf("review the verification endpoints before switching this binding")
		}
		// Derived endpoints belong to a delivery, never to the saved binding.
		// Check the last known service names without copying live evidence.
		checked := b
		if kind.EndpointFromTarget {
			all, err := store.ListDeployments(ctx, tx, current.ID)
			if err != nil {
				return err
			}
			_, last, found, err := deploy.CurrentPlace(all, current.ID, from.ID, b.ID, func(id string) ([]store.DeploymentBinding, error) { return store.ListDeploymentBindings(ctx, tx, id) })
			if err != nil {
				return err
			}
			if found {
				checked.Endpoints = last.Endpoints
			}
		}
		if err := s.checkSwitchVersion(ctx, tx, adapter, checked, to, v); err != nil {
			return err
		}
		if err := checkSwitchJobs(ctx, tx, b, to.ID, adapter.Manifest().Capabilities.EventuallyConsistentReadBack); err != nil {
			return err
		}
		scope, err := s.switchScope(ctx, tx, b, to, v.ID)
		if err != nil {
			return err
		}
		oldHash, previous, err := approval.StandingReplacement(ctx, tx, from, s.Clock.Now())
		if err != nil {
			return err
		}
		newHash, destination, err := approval.StandingReplacement(ctx, tx, to, s.Clock.Now())
		if err != nil {
			return err
		}
		others, err := store.ListBindings(ctx, tx, consumerID, to.ID)
		if err != nil {
			return err
		}
		out = BindingSwitchReview{BindingReview: deploy.BindingReview(b), BindingID: b.ID, FromCertificateID: from.ID, CertificateID: to.ID, VersionID: v.ID, Fingerprint: v.Fingerprint, Previous: previous, Destination: destination, OtherBindings: len(others)}
		// Beside other places of the new certificate it is delivered with them,
		// so their window applies. Otherwise the place keeps the one it has.
		before, err := ScheduleIn(ctx, tx, current, from.ID)
		if err != nil {
			return err
		}
		after := before
		if len(others) != 0 {
			if after, err = ScheduleIn(ctx, tx, current, to.ID); err != nil {
				return err
			}
			if after.own != before.own {
				out.Window = switchWindow(after)
			}
		}
		snapshot := store.JSONString([]any{oldHash, newHash, checked.Endpoints, scope.Named(), after.own, current.OwnerTeamID, from.OwnerTeamID, to.OwnerTeamID, out})
		out.ReviewToken = fmt.Sprintf("%x", sha256.Sum256([]byte(snapshot)))
		if !apply {
			return nil
		}
		if review != out.ReviewToken {
			return conflictf("the binding, version or renewal permissions changed. Review the switch again")
		}
		next := b
		next.ID, next.CertificateID, next.Created = store.NewID("bnd"), to.ID, s.Clock.Now()
		if _, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "binding:"+next.ID); err != nil {
			return err
		}
		if err := store.DeleteBinding(ctx, tx, b.ID); err != nil {
			return err
		}
		if err := s.Approvals.EndFirstDelivery(ctx, tx, a.who.ID, b.ID, ""); err != nil {
			return err
		}
		if err := s.addBinding(ctx, tx, a.who.ID, next, nil); err != nil {
			return err
		}
		if err := store.SetPairWindow(ctx, tx, DeliveryPair{ConsumerID: current.ID, CertificateID: to.ID}, after.own); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO binding_switches(binding_id) VALUES(?)`, next.ID); err != nil {
			return err
		}
		if err := s.Approvals.BindingAdded(ctx, tx, a.who.ID, next); err != nil {
			return err
		}
		if err := s.Deployer.BindingRemoved(ctx, tx, current.ID, from.ID); err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "consumer", current.ID, liveExpiring+b.ID); err != nil {
			return err
		}
		out.BindingID = next.ID
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "binding.switched", ObjectType: "binding", ObjectID: next.ID,
			Detail: map[string]any{"consumer": consumerID, "previousBinding": b.ID, "previousCertificate": from.ID, "certificate": to.ID, "version": v.ID, "deliveryPending": true}})
	})
	return out, err
}

func (s *Service) checkSwitchVersion(ctx context.Context, q store.Querier, adapter adapters.Adapter, b store.Binding, c store.Certificate, v store.Version) error {
	now := s.Clock.Now()
	if v.ImportRestriction != "" || now.Before(v.NotBefore) || !now.Before(v.NotAfter) {
		return conflictf("choose an unrestricted certificate valid now")
	}
	if blocked, err := store.VersionDeliveryBlocked(ctx, q, v.ID); err != nil {
		return err
	} else if blocked {
		return conflictf("this certificate has been revoked, is on hold for ACME revocation, or its private key leaked")
	}
	if adapter.Manifest().Capabilities.ReceivesPrivateKey {
		if err := checkVersionKey(ctx, q, v, b.ConnectionProfileID); err != nil {
			return err
		}
	}
	certs, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(certs) != 1 || pki.Fingerprint(certs[0]) != v.Fingerprint {
		return invalid("the replacement leaf could not be validated")
	}
	leaf := certs[0]
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return invalid("choose a currently valid end-entity certificate")
	}
	kind, known := adapter.Manifest().BindingKind(b.Kind)
	if !known {
		return invalid("unknown binding kind")
	}
	if (len(b.Endpoints) > 0 || kind.EndpointFromTarget) && (len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0) &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return invalid("choose a certificate that supports TLS server authentication")
	}
	place, err := PlaceForKeyCheck(ctx, q, adapter, b)
	if err != nil {
		return err
	}
	if err := checkPlaceCertificate(adapter, place, c); err != nil {
		return err
	}
	if err := checkPlaceIssuers(ctx, q, adapter, place, c, v); err != nil {
		return err
	}
	if checker, ok := adapter.(adapters.PlaceNameCheck); ok {
		if err := checker.CheckPlaceNames(place, "", adapters.LeafNames(leaf)); err != nil {
			return invalid("%v", err)
		}
	}
	for _, ep := range b.Endpoints {
		name := ep.SNI
		if name == "" {
			name = ep.Host
		}
		if leaf.VerifyHostname(name) != nil {
			return invalid("the replacement certificate does not cover %s", name)
		}
	}
	return nil
}

// An existing create-pair approval cannot authorize a replacement. Include
// the previous pairing, its certificate, the connection and the issued version.
func (s *Service) switchScope(ctx context.Context, q store.Querier, b store.Binding, c store.Certificate, version string) (approval.Scope, error) {
	sc := approval.Scope{Action: approval.ActionPair, Certificate: c.ID, CAProfile: c.CAProfileID, Consumer: b.ConsumerID, Connection: b.ConnectionProfileID,
		Certificates: []string{b.CertificateID}, Bindings: []string{b.ID}, Version: version, PairKind: b.Kind, PairParams: map[string]string{"review": deploy.BindingReview(b)}, DNSProfiles: c.DNSProfileIDs}
	consumer, err := store.GetConsumer(ctx, q, b.ConsumerID)
	if err != nil {
		return sc, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return sc, err
	}
	sc.ForcePair = adapter.Manifest().Capabilities.ReceivesPrivateKey
	if sc.ForcePair {
		if err := checkKeyReaches(ctx, q, c.ID, b.ConnectionProfileID, b.Kind); err != nil {
			return sc, err
		}
	}
	host, err := store.WorkerHostIDForConnection(ctx, q, b.ConnectionProfileID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return sc, err
	}
	sc.WorkerHost = host
	return s.Approvals.ManualDeliveryScope(ctx, q, sc, version)
}

func checkSwitchJobs(ctx context.Context, q store.Querier, b store.Binding, destination string, eventual bool) error {
	if err := deploy.CheckServiceApply(ctx, q, b.ConnectionProfileID, []string{b.ID}, ""); err != nil {
		return serviceApplyConflict(err)
	}
	if pin, _, err := workerchan.BindingPreparation(ctx, q, b.ID); err != nil {
		return err
	} else if pin != "" {
		return conflictf("finish setup job %s before switching", pin)
	}
	held, err := store.UnfinishedPlaces(ctx, q, b.ConsumerID, b.ID)
	if err != nil {
		return err
	}
	if len(held) > 0 {
		return conflictf("resolve delivery %s before switching", held[0].DeploymentID)
	}
	// Include jobs that have no plan yet. A retry of such a job would
	// otherwise discover a pairing that didn't exist at admission.
	var busy bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments d
 WHERE d.consumer_id=? AND d.certificate_id IN (?,?) AND d.mode<>'import' AND d.state<>'superseded'
 AND NOT EXISTS(SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)
 AND (d.state IN ('pending','running','needs_attention','rolling_back')
 OR EXISTS(SELECT 1 FROM jobs j WHERE j.id IN (d.job_id,d.rollback_job_id) AND j.state IN ('queued','running','needs_attention','failed'))))`, b.ConsumerID, b.CertificateID, destination).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return conflictf("finish or retire outstanding deliveries for both certificates on this consumer before switching")
	}
	if eventual {
		hold, err := deploy.UnresolvedAtomicWrite(ctx, q, b.ConnectionProfileID, []adapters.Binding{{Kind: b.Kind, Params: b.Params}}, "", "")
		if err != nil {
			return err
		}
		if hold != nil {
			return conflictf("%s", hold.Reason)
		}
	}
	return nil
}

// The scheduler checks before requesting approval and admission checks again
// in the writer transaction. The hold covers the entire consumer/certificate
// group because one delivery plans all its places together.
func checkSwitchDelivery(ctx context.Context, q store.Querier, actor, consumer string, v store.Version, review *RedeployReview) error {
	var held bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM binding_switches s JOIN bindings b ON b.id=s.binding_id
 WHERE s.pending=1 AND b.consumer_id=? AND b.certificate_id=?)`, consumer, v.CertificateID).Scan(&held); err != nil {
		return err
	}
	if !held {
		return nil
	}
	if actor == "system" {
		return errAlreadyDelivered
	}
	if review == nil || !review.BindingSwitch || review.PreviousDeploymentID != "" || approval.IsMCP(ctx) {
		return conflictf("review all bindings on this consumer and explicitly deliver the switched certificate")
	}
	latest, err := store.LatestVersion(ctx, q, v.CertificateID)
	if err != nil {
		return err
	}
	if latest.ID != v.ID {
		return conflictf("the replacement version changed. Review the current certificate")
	}
	return nil
}
