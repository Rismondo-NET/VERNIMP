package httpapi

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// redeliveryView is what happens after a delivery that did not reach the
// consumer, and what the consumer serves in the meantime.
type redeliveryView struct {
	State         string  `json:"state"`
	Reason        string  `json:"reason,omitempty"`
	Note          string  `json:"note"`
	Attempts      int     `json:"attempts"`
	Limit         int     `json:"limit"`
	NextAttemptAt *string `json:"nextAttemptAt"`
	// Restored says that the previous certificate was put back and checked.
	Restored          bool    `json:"restored"`
	ServedUntil       *string `json:"servedUntil"`
	ServedFingerprint string  `json:"servedFingerprint,omitempty"`
	// ServedDiffers says that several bindings are meant which serve different
	// certificates again. ServedUntil is then when the first of them expires.
	ServedDiffers bool `json:"servedDiffers,omitempty"`
	// ServedVersion is the number of that version when it is one of this certificate.
	ServedVersion int `json:"servedVersion,omitempty"`
}

// revokedUse is a revoked version that a binding was last seen to use, when, and
// whether a TLS check saw it or only a read-back of the selection.
type revokedUse struct {
	Version int     `json:"version"`
	SeenAt  *string `json:"seenAt"`
	Live    bool    `json:"live"`
}

// revokedInUse maps the bindings that still use revoked versions to those.
func (s *Server) revokedInUse(ctx context.Context, bindings []store.Binding) (map[string][]revokedUse, error) {
	out, read := map[string][]revokedUse{}, map[string]bool{}
	for _, b := range bindings {
		if read[b.CertificateID] {
			continue
		}
		read[b.CertificateID] = true
		places, err := store.RevokedInUse(ctx, s.db(), b.CertificateID)
		if err != nil {
			return nil, err
		}
		for _, p := range places {
			out[p.BindingID] = append(out[p.BindingID], revokedUse{Version: p.Version, SeenAt: stamp(p.Seen), Live: p.Observed})
		}
	}
	return out, nil
}

// redeliveryViews maps the bindings of the consumer for the certificate to what
// follows their newest delivery. Those where nothing follows are missing.
func (s *Server) redeliveryViews(ctx context.Context, sn *snapshot, consumer store.Consumer, certificateID string) (map[string]*redeliveryView, error) {
	versions := sn.versions[certificateID]
	if len(versions) == 0 {
		return nil, nil
	}
	all, err := s.Service.RedeliveryStatus(ctx, consumer, versions[0], sn.scheduleOf)
	if err != nil {
		return nil, err
	}
	out := map[string]*redeliveryView{}
	for _, r := range all {
		for _, place := range r.Places {
			v := describeRedelivery(r, place)
			for i, version := range versions {
				if version.Fingerprint == v.ServedFingerprint {
					v.ServedVersion = sn.versionViews(certificateID)[i].Number
				}
			}
			out[place] = v
		}
	}
	return out, nil
}

// describeRedelivery tells what the given bindings of r serve again.
func describeRedelivery(r *lifecycle.Redelivery, places ...string) *redeliveryView {
	v := &redeliveryView{State: r.State, Reason: r.Reason, Note: cause.RedeliveryNote(r.State, r.Reason), Attempts: r.Attempts, Limit: r.Limit,
		NextAttemptAt: stamp(r.Next), Restored: r.Restored}
	var first time.Time
	for i, id := range places {
		served := r.Served[id]
		if i == 0 {
			v.ServedFingerprint = served.Fingerprint
		} else if served.Fingerprint != r.Served[places[0]].Fingerprint {
			v.ServedFingerprint, v.ServedDiffers = "", true
		}
		if !served.Until.IsZero() && (first.IsZero() || served.Until.Before(first)) {
			first = served.Until
		}
	}
	v.ServedUntil = stamp(first)
	return v
}

// alertDeliveries reads the delivery evidence of alerts the caller may see, by
// position. What follows the failed deliveries is read for all at once, and only
// for those whose certificate and consumer the caller may see as well.
func (s *Server) alertDeliveries(ctx context.Context, alerts []store.Alert, scheduleOf lifecycle.ScheduleReader) ([]*alertDelivery, error) {
	out := make([]*alertDelivery, len(alerts))
	var failed []*alertDelivery
	var pairs []lifecycle.DeliveryPair
	for i, a := range alerts {
		d, err := s.alertEvidence(ctx, a)
		if err != nil {
			return nil, err
		}
		if out[i] = d; d != nil && a.State == "open" && strings.HasPrefix(a.Condition, "deploy_failed:") {
			failed = append(failed, d)
			pairs = append(pairs, lifecycle.DeliveryPair{ConsumerID: d.deployment.ConsumerID, CertificateID: d.deployment.CertificateID})
		}
	}
	facts, err := s.Service.RedeliveryFacts(ctx, pairs)
	if err != nil {
		return nil, err
	}
	for _, d := range failed {
		if d.redelivery, d.urgency, err = s.alertRedelivery(ctx, facts, d, scheduleOf); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// visibleAlerts keeps those that the caller may see.
func (s *Server) visibleAlerts(c *call, alerts []store.Alert) ([]store.Alert, error) {
	var out []store.Alert
	for _, a := range alerts {
		visible, err := s.visibleTeamResource(c, a.ObjectType, a.ObjectID)
		if visible && err == nil {
			visible, err = lifecycle.AlertCertificateReadable(c.r.Context(), s.db(), a)
		}
		if err != nil {
			return nil, err
		}
		if visible {
			a.Message = lifecycle.AlertMessage(a)
			// Match only the public leaf on this alert and only for the
			// reader of listener attempts. Never persist an unassigned
			// attempt in a tenant, a notification or a clearance token.
			if a.State == "open" && a.Condition == lifecycle.ConditionExpiring && a.RenewalEvidence["deviceRenewal"] == "est" && a.RenewalEvidence["ended"] != true {
				fp, _ := a.RenewalEvidence["deviceFingerprint"].(string)
				if s.unmatchedAttempts(c).FailedKeyProof(fp, s.Clock.Now()) {
					a.RenewalEvidence = maps.Clone(a.RenewalEvidence)
					a.RenewalEvidence["deviceRenewal"] = "est_key"
					_, summary := notify.Words(a)
					a.Message += " " + summary
				}
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// alertRedelivery is the same for the alert of a failed delivery, and how urgent
// it is. It is read now: the certificate page and the alert must not disagree
// until the next scheduler pass.
func (s *Server) alertRedelivery(ctx context.Context, facts lifecycle.RedeliveryFacts, delivery *alertDelivery, scheduleOf lifecycle.ScheduleReader) (*redeliveryView, string, error) {
	all, err := s.Service.RedeliveryStatusFrom(ctx, facts, delivery.consumer, delivery.deployment.CertificateID, scheduleOf)
	if err != nil {
		return nil, "", err
	}
	for _, r := range all {
		if r.DeploymentID == delivery.deployment.ID && r.InAlert() {
			return describeRedelivery(r, r.Places...), r.Severity, nil
		}
	}
	return nil, "", nil
}
