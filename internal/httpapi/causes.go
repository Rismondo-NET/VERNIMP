package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// causeView is why something failed or waits, for the operator: a stable code,
// one sentence, and the evidence as fields. The free text next to it in the same
// view stays for readers that already use it.
type causeView struct {
	Code string `json:"code"`
	// Summary is one sentence in plain words. It names no step and no class of
	// retry.
	Summary string `json:"summary"`
	// Severity is "error" when the system is left in a state nobody has proved,
	// "warning" when it failed and was put back and the putting back was checked,
	// "info" for what an administrator asked for.
	Severity string         `json:"severity"`
	Evidence map[string]any `json:"evidence"`
	// NextStep, Page and PageName come with the cause of an alert whose cause
	// is its condition. The messages about the alert say the same.
	NextStep string `json:"nextStep,omitempty"`
	Page     string `json:"page,omitempty"`
	PageName string `json:"pageName,omitempty"`
}

// Evidence is a required object on the wire, even for causes without facts.
func (c causeView) MarshalJSON() ([]byte, error) {
	type wireCause causeView
	if c.Evidence == nil {
		c.Evidence = map[string]any{}
	}
	return json.Marshal(wireCause(c))
}

func newCause(c cause.Cause, rolledBack bool, severity string) *causeView {
	ev := c.Evidence
	if ev == nil {
		ev = map[string]any{}
	}
	return &causeView{Code: c.Code, Summary: cause.Sentence(c, rolledBack), Severity: severity, Evidence: ev}
}

// deliveryCause is the cause of a delivery that went wrong, nil when none did.
func deliveryCause(d store.Deployment, places []store.DeploymentBinding) *causeView {
	if d.FailureCode == "" {
		return nil
	}
	c := cause.Cause{Code: d.FailureCode, Evidence: d.FailureEvidence}
	if d.FailureCode == cause.LossyRollbackAcknowledgementRequired { // the person agrees on the page of the place
		if c.Evidence = maps.Clone(c.Evidence); c.Evidence == nil {
			c.Evidence = map[string]any{}
		}
		c.Evidence["consumerId"] = d.ConsumerID
	}
	rolledBack := d.State == deploy.StateRolledBack
	unproved := false
	for _, p := range places {
		unproved = unproved || p.RestoredUnverified()
	}
	if d.FailureCode == cause.RolledBackByAdmin {
		confirmed := rolledBack && !unproved
		if confirmed || d.State == deploy.StateRollingBack {
			return newCause(c, confirmed, "info")
		}
		return newCause(c, false, "error")
	}
	severity := "error"
	if (rolledBack && !unproved) || d.FailureCode == "verification_propagation_pending" {
		severity = "warning"
	}
	return newCause(c, rolledBack, severity)
}

// connectionGuidance names the system of a failed delivery, and the connection
// of a failure that is solved there. The recorded failure is historical: once the credential works
// again, the next step comes from the current connection, without changing the
// audit trail or exposing profile details.
func (s *Server) connectionGuidance(ctx context.Context, id string, c *causeView) {
	if c == nil {
		return
	}
	switch c.Code {
	case cause.CredentialRejected, cause.DeviceIdentityChanged, cause.DeviceUnreachable,
		cause.DeviceRateLimited, cause.DeviceRefused, cause.DeviceStateChanged:
	default:
		return
	}
	var consumer, connection, name, status, state string
	if err := s.db().QueryRowContext(ctx, `SELECT con.name,p.id,p.name,p.status,j.state FROM deployments d
		JOIN active_consumers con ON con.id=d.consumer_id
		JOIN connection_profiles p ON p.id=con.connection_profile_id
		JOIN jobs j ON j.id=d.job_id WHERE d.id=?`, id).Scan(&consumer, &connection, &name, &status, &state); err != nil {
		return
	}
	ev := maps.Clone(c.Evidence)
	if ev == nil {
		ev = map[string]any{}
	}
	c.Evidence = ev
	ev["consumerName"] = consumer
	solvedThere := c.Code == cause.CredentialRejected || c.Code == cause.DeviceIdentityChanged
	if solvedThere && authz.VisibleOwner(ctx, "") {
		ev["connectionProfileId"], ev["connectionProfile"] = connection, name
	}
	c.Summary = cause.Sentence(cause.Cause{Code: c.Code, Evidence: ev}, false)
	if c.Code != cause.CredentialRejected || status != store.StatusOK {
		return
	}
	ev["credentialReplaced"] = true
	c.Summary = consumer + " rejected the previous credential."
	if state == "queued" || state == "running" {
		ev["retryRunning"] = true
	}
}

// windowGuidance adds when the maintenance window opens, if it is closed now.
// Before that VERNIMP does not ask again by itself about a service that is held,
// and never if the window is too short.
func (s *Server) windowGuidance(ctx context.Context, sn *snapshot, d store.Deployment, c *causeView) error {
	if c == nil || d.State != deploy.StateNeedsAttention || d.SupersededBy != "" || !slices.Contains(cause.HeldServices(), c.Code) {
		return nil
	}
	policy, err := store.GetPolicy(ctx, s.db())
	if err != nil || !policy.ContinueHeld {
		return err
	}
	rule, err := sn.scheduleOf(sn.consumers[d.ConsumerID], d.CertificateID)
	c.Evidence = lifecycle.WindowEvidence(rule, c.Evidence, sn.now)
	return err
}

// jobCause is the cause of a job that failed or waits, nil when it does not.
func jobCause(code string, evidence map[string]any) *causeView {
	if code == "" {
		return nil
	}
	severity := "error"
	if code == cause.ApprovalMissing || code == cause.Parked || code == cause.CertificateRegistrationPending || code == cause.ClockOffset {
		severity = "warning"
	}
	return newCause(cause.Cause{Code: code, Evidence: evidence}, false, severity)
}

// servingCause uses the most recent check of each named endpoint. No leaf
// means no comparison. Prefer an observed mismatch when both problems exist.
func servingCause(places []store.DeploymentBinding, observations []store.Observation) cause.Cause {
	type target struct {
		deployment, binding string
		endpoint            store.Endpoint
	}
	latest := map[target]store.Observation{}
	for _, o := range observations {
		if o.Purpose == "deploy" {
			latest[target{o.DeploymentID, o.BindingID, store.Endpoint{Host: o.Host, Port: o.Port, SNI: o.SNI}}] = o
		}
	}
	var problems []map[string]any
	primary := -1
	for _, p := range places {
		for _, ep := range p.Endpoints {
			o, ok := latest[target{p.DeploymentID, p.BindingID, ep}]
			if !ok || (o.Error == "" && o.FingerprintMatch) {
				continue
			}
			ev := map[string]any{"endpoint": net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)), "bindingId": p.BindingID, "checkedAt": stamp(o.Checked)}
			mismatch := o.Error == "" && o.ServedLeafFP != "" && o.Expected != "" && o.ServedLeafFP != o.Expected
			if mismatch {
				ev["servedFingerprint"], ev["expectedFingerprint"] = o.ServedLeafFP, o.Expected
			}
			problems = append(problems, ev)
			if mismatch && primary < 0 {
				primary = len(problems) - 1
			}
		}
	}
	if len(problems) == 0 {
		return cause.Cause{}
	}
	code := cause.EndpointNotObservable
	if primary >= 0 {
		code = cause.ServedOtherCertificate
		// The console shows the first endpoint in detail and lists the others.
		problems[0], problems[primary] = problems[primary], problems[0]
	}
	ev := maps.Clone(problems[0])
	ev["endpoints"] = problems
	return cause.Cause{Code: code, Evidence: ev}
}

// alertCause is what an alert says in words. The ones about a delivery take it
// from the delivery; the others say what their condition is.
func (s *Server) alertCause(ctx context.Context, delivery *alertDelivery, a store.Alert) (c *causeView, severity, _ string) {
	kind, rest, _ := strings.Cut(a.Condition, ":")
	title, summary := notify.Words(a)
	severity = "error"
	if kind == "chain_problem" || kind == "expiring" || kind == cause.DiscoveryExpiring || kind == cause.ADCSListUnknown {
		severity = "warning"
	}
	switch kind {
	case cause.IssuanceFailed:
		code, _ := a.RenewalEvidence["profileCause"].(string)
		ev, _ := a.RenewalEvidence["profileEvidence"].(map[string]any)
		switch code {
		case cause.IssuanceAddressRefused, cause.CredentialRejected, cause.DNSProviderAuth, cause.DNSKeyRejected,
			cause.DNSProviderUnreachable, cause.DNSProviderUnavailable:
			if len(ev) > 0 {
				return newCause(cause.Cause{Code: code, Evidence: ev}, false, severity), severity, title
			}
		}
	case cause.PriorAtomicUploadUnresolved:
		ev := map[string]any{"detail": a.Message}
		if job, ok := a.RenewalEvidence["job"].(string); ok {
			ev["job"] = job
		}
		if a.ObjectType == "job" {
			ev = map[string]any{"job": a.ObjectID, "recoveryStopped": true}
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case cause.ManualCSRReady:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", title
	case cause.DiscoveryCTExternal:
		ev := a.RenewalEvidence
		if ev == nil {
			ev = map[string]any{}
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev},
			"warning", title
	case cause.CRLPublicationFailed:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", title
	case cause.CRLRestoreHold:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", title
	case cause.IssuingCAExpiring:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", title
	case cause.IssuingCAExpiryCheckFailed:
		return &causeView{Code: kind, Summary: a.Message, Severity: "error", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"error", title
	case cause.IssuingCARetired:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"certificateId": a.ObjectID}},
			"warning", title
	case cause.IssuingCATrustChanged:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", title
	case cause.AgentUpdateReleaseHalted:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", title
	case cause.AgentUpdateSlotStalled:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", title
	case cause.AgentUpdateRetriesExhausted:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", title
	case "deploy_failed":
		if delivery != nil {
			if c = deliveryCause(delivery.deployment, delivery.places); c != nil {
				s.connectionGuidance(ctx, delivery.deployment.ID, c)
				switch c.Severity {
				case "warning":
					title, severity = "Delivery failed and was rolled back", "warning"
				case "info":
					severity = "warning"
				}
				if next := delivery.redelivery; next != nil {
					c.Evidence = maps.Clone(c.Evidence)
					if c.Evidence == nil {
						c.Evidence = map[string]any{}
					}
					c.Evidence["redelivery"] = next
					if delivery.urgency != "" {
						c.Severity, severity = delivery.urgency, delivery.urgency
					}
				}
				return c, severity, title
			}
		}
	case cause.UnmanagedExpiring:
		return s.unmanagedCause(ctx, a, rest), "warning", title
	case cause.FoundExpiring:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"fingerprint": a.ObjectID}}, "warning", title
	case "live_expiring":
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"bindingId": rest}}, "warning", title
	case "live_stale", "delivery_window_expiry", windowInvalid:
		ev := map[string]any{"consumerId": a.ObjectID}
		if rest != "" {
			ev["bindingId"] = rest
			if kind == windowInvalid { // the own window of a certificate there
				delete(ev, "bindingId")
				ev["certificateId"] = rest
			}
		}
		for _, key := range []string{"blackout", "startsAt", "opensAt", "endsAt"} {
			if v, ok := a.RenewalEvidence[key]; ok {
				ev[key] = v
			}
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case "not_serving":
		served := title
		// Without a stored check nothing says what the endpoint serves.
		title = "Live verification needs review"
		if delivery != nil {
			places := delivery.places
			seen := map[string]bool{}
			var ids []string
			for _, p := range places {
				if !seen[p.DeploymentID] {
					seen[p.DeploymentID] = true
					ids = append(ids, p.DeploymentID)
				}
			}
			if observations, err := store.DeploymentViewObservations(ctx, s.db(), ids); err == nil {
				problem := servingCause(places, observations)
				if problem.Code != "" {
					view := newCause(problem, false, severity)
					if problem.Code == cause.EndpointNotObservable {
						view.Summary = "The TLS check did not return a certificate. Check DNS, connectivity and the listener."
						return view, severity, "Could not check the endpoint certificate"
					}
					return view, severity, served
				}
			}
		}
	case store.StatusCredentialRejected:
		if a.ObjectType == "dns_profile" {
			return newCause(cause.Cause{Code: cause.CredentialRejected, Evidence: map[string]any{"dnsProfileId": a.ObjectID}}, false, severity), severity, title
		}
		// A CA that refused an External Account Binding credential has a next step
		// of its own.
		if a.ObjectType == "ca_profile" {
			if p, err := store.GetCAProfile(ctx, s.Service.DB.SQL(), a.ObjectID); err == nil && acme.EABRejected(p) {
				return newCause(cause.Cause{Code: cause.CAEABRejected, Evidence: map[string]any{"caProfileId": p.ID}}, false, severity), severity, title
			}
			return newCause(cause.Cause{Code: cause.CredentialRejected, Evidence: map[string]any{"caProfileId": a.ObjectID}}, false, severity), severity, title
		}
		return newCause(cause.Cause{Code: cause.CredentialRejected, Evidence: map[string]any{"connectionProfileId": a.ObjectID}}, false, severity), severity, title
	case deploy.ConditionDeviceIdentity:
		return newCause(cause.Cause{Code: cause.DeviceIdentityChanged, Evidence: map[string]any{"detail": a.Message, "connectionProfileId": a.ObjectID}}, false, severity), severity, title
	case "approval_due":
		ev := map[string]any{"detail": a.Message}
		maps.Copy(ev, a.RenewalEvidence)
		if notify.DeliveryOnly(ev) {
			ev["action"] = "deliver"
		}
		return &causeView{Code: kind, Summary: summary, Severity: "warning", Evidence: ev}, "warning", title
	case "approval_missing", "renewal_not_extended", "renewal_too_soon", "clock_skew", cause.ClockOffset:
		// Each says in its message what is planned and what a person can do.
		ev := a.RenewalEvidence
		if ev == nil {
			ev = map[string]any{}
		}
		ev["detail"] = a.Message
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case cause.CAReissueWaits:
		reissueKey := "caProfileId"
		if a.ObjectType == "ca_reissue" {
			reissueKey = "reissueId"
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{reissueKey: a.ObjectID}}, "warning", title
	case cause.SetupWaits:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"setupId": a.ObjectID}}, "warning", title
	case cause.RevokedInUse, cause.LeakedKey:
		return &causeView{Code: kind, Summary: a.Message, Severity: "error", Evidence: map[string]any{"certificateId": a.ObjectID}}, "error", title
	case cause.NameUnreachable:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"certificateId": a.ObjectID}},
			"warning", title
	case cause.HostInspectOnly:
		why := cause.Cause{Code: kind, Evidence: map[string]any{"consumerId": a.ObjectID}}
		return newCause(why, false, "warning"), "warning", title
	case cause.HostIdentityExpiring, cause.HostIdentityExpired:
		if kind == cause.HostIdentityExpiring {
			severity = "warning"
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: severity, Evidence: map[string]any{"hostId": a.ObjectID}}, severity, title
	case cause.HostIdentityCopied, cause.HostIdentityReturned, cause.RenewalUnseen, "host_silent", "worker_lease_unknown":
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"hostId": a.ObjectID}}, "warning", title
	case workerchan.TrustRootsCondition:
		ev := map[string]any{"hostId": a.ObjectID}
		var ca string
		if s.db().QueryRowContext(ctx, `SELECT r.ca_profile_id FROM host_roots r JOIN jobs j ON j.id=r.job_id
			WHERE r.host_id=? AND j.state IN ('failed','needs_attention') ORDER BY r.requested_ms DESC LIMIT 1`, a.ObjectID).Scan(&ca) == nil {
			ev["caProfileId"] = ca
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case cause.CertificateRegistrationUnconfirmed:
		return newCause(cause.Cause{Code: kind}, false, "warning"), "warning", title
	case "connection_certificate_expiry":
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{"connectionProfileId": a.ObjectID}}, "warning", title
	case approval.ConditionApproverDisabled:
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", title
	case "sign_in_certificate_expiry":
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", title
	case "notification_failed":
		return &causeView{Code: kind, Severity: "error", Summary: a.Message, Evidence: map[string]any{}}, "error", title
	case cause.BackupRetention: // names the file and the folder
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", title
	case cause.TenantNetworkMissing:
		return &causeView{Code: kind, Severity: severity, Summary: a.Message, Evidence: map[string]any{}}, severity, title
	case cause.ErasureLedgerInvalid, cause.ErasureWALUnconfirmed, cause.ErasuresAfterBackupUnknown:
		// The sentence says what happened; the alert's message, with the
		// backup time or the reason, follows as a fact.
		severity = "warning"
		if kind == cause.ErasureLedgerInvalid {
			severity = "error"
		}
		return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message}}, false, severity), severity, title
	case "restored", "not_contacted_since_restore", "backup_stale":
		return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message, "objectId": a.ObjectID}}, false, "warning"), "warning", title
	}
	// The sentence is the one of the messages. The alert's own message, with
	// what was found this time, follows as a fact.
	ev := map[string]any{"detail": a.Message}
	if kind == cause.Expiring && a.RenewalEvidence["deviceRenewal"] != nil {
		ev["expiresAt"] = a.RenewalEvidence["expires_at"]
	}
	if endpoint, _ := a.RenewalEvidence["endpoint"].(string); endpoint != "" && a.ObjectType == monitor.ObjectType {
		ev["endpoint"] = endpoint
	}
	return &causeView{Code: kind, Summary: summary, Severity: severity, Evidence: ev}, severity, title
}
