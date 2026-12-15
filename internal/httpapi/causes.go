package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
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
	rolledBack := d.State == deploy.StateRolledBack
	unproved := false
	for _, p := range places {
		unproved = unproved || p.RestoredUnverified()
	}
	if d.FailureCode == cause.RolledBackByAdmin && !unproved {
		return newCause(c, true, "info")
	}
	severity := "error"
	if (rolledBack && !unproved) || d.FailureCode == "verification_propagation_pending" {
		severity = "warning"
	}
	return newCause(c, rolledBack, severity)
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
		binding  string
		endpoint store.Endpoint
	}
	latest := map[target]store.Observation{}
	for _, o := range observations {
		if o.Purpose == "deploy" {
			latest[target{o.BindingID, store.Endpoint{Host: o.Host, Port: o.Port, SNI: o.SNI}}] = o
		}
	}
	var problems []map[string]any
	primary := -1
	for _, p := range places {
		for _, ep := range p.Endpoints {
			o, ok := latest[target{p.BindingID, ep}]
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
func (s *Server) alertCause(ctx context.Context, sn *snapshot, a store.Alert) (c *causeView, severity, title string) {
	kind, rest, _ := strings.Cut(a.Condition, ":")
	title, severity = alertTitles[kind], "error"
	if title == "" {
		title = kind
	}
	if kind == "chain_problem" || kind == "expiring" || kind == cause.DiscoveryExpiring {
		severity = "warning"
	}
	switch kind {
	case cause.PriorAtomicUploadUnresolved:
		ev := map[string]any{"detail": a.Message}
		if job, ok := a.RenewalEvidence["job"].(string); ok {
			ev["job"] = job
		}
		if a.ObjectType == "job" {
			ev = map[string]any{"job": a.ObjectID, "recoveryStopped": true}
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", "Certificate upload unconfirmed"
	case cause.ManualCSRReady:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", "Manual renewal CSR ready"
	case cause.DiscoveryCTExternal:
		ev := a.RenewalEvidence
		if ev == nil {
			ev = map[string]any{}
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev},
			"warning", "Unknown certificate issuances"
	case cause.CRLPublicationFailed:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", "CRL publication failed"
	case cause.CRLRestoreHold:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", "CRL refresh held by restore"
	case cause.IssuingCAExpiring:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", "Issuing CA expiry"
	case cause.IssuingCAExpiryCheckFailed:
		return &causeView{Code: kind, Summary: a.Message, Severity: "error", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"error", "Issuing CA expiry check failed"
	case cause.IssuingCARetired:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"certificateId": a.ObjectID}},
			"warning", "Certificate's issuing CA retired"
	case cause.IssuingCATrustChanged:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"caProfileId": a.ObjectID}},
			"warning", "Issuing CA trust anchors changed"
	case cause.AgentUpdateReleaseHalted:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", "Production agent rollout halted"
	case cause.AgentUpdateSlotStalled:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", "Agent update slot held by an unknown trial"
	case cause.AgentUpdateRetriesExhausted:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning"}, "warning", "Agent update retries exhausted"
	case "deploy_failed":
		if d, ok := sn.latest(a.ObjectID, rest); ok {
			if c = deliveryCause(d, sn.places[d.ID]); c != nil {
				switch c.Severity {
				case "warning":
					title, severity = "Delivery failed and was rolled back", "warning"
				case "info":
					severity = "warning"
				}
				return c, severity, title
			}
		}
	case "live_expiring":
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"bindingId": rest}}, "warning", "Served certificate near expiry"
	case "not_serving":
		// An import-only job never changed which certificate the listener serves.
		for _, d := range sn.deployments {
			if d.Retired || d.ConsumerID != a.ObjectID || d.CertificateID != rest || d.Mode == deploy.ModeImport {
				continue
			}
			if observations, err := store.ListObservations(ctx, s.Service.DB.SQL(), d.ID); err == nil {
				places := sn.places[d.ID]
				if a.State == "open" {
					places, err = store.ActivePlaces(ctx, s.Service.DB.SQL(), d, places)
					if err != nil {
						break
					}
				}
				problem := servingCause(places, observations)
				if problem.Code != "" {
					view := newCause(problem, false, severity)
					if problem.Code == cause.EndpointNotObservable {
						view.Summary = "The TLS check did not return a certificate. Check DNS, connectivity and the listener."
						return view, severity, "Could not check the endpoint certificate"
					}
					return view, severity, title
				}
			}
			break
		}
		title = "Live verification needs review"
	case store.StatusCredentialRejected:
		// A CA that refused an External Account Binding credential has a next step
		// of its own.
		if a.ObjectType == "ca_profile" {
			if p, err := store.GetCAProfile(ctx, s.Service.DB.SQL(), a.ObjectID); err == nil && acme.EABRejected(p) {
				return newCause(cause.Cause{Code: cause.CAEABRejected, Evidence: map[string]any{"caProfileId": p.ID}}, false, severity), severity, title
			}
		}
		return newCause(cause.Cause{Code: cause.CredentialRejected}, false, severity), severity, title
	case deploy.ConditionDeviceIdentity:
		return newCause(cause.Cause{Code: cause.DeviceIdentityChanged, Evidence: map[string]any{"detail": a.Message}}, false, severity), severity, "A device answers as another device"
	case "approval_due", "approval_missing":
		title := "Waiting for an approval"
		if kind == "approval_due" {
			title = "Renewal needs approval soon"
			if missing, ok := a.RenewalEvidence["missing"].([]any); ok && len(missing) > 0 {
				deliveryOnly := true
				for _, item := range missing {
					gap, _ := item.(map[string]any)
					if gap["action"] != "deliver" {
						deliveryOnly = false
						break
					}
				}
				if deliveryOnly {
					title = "Automatic delivery needs approval"
					a.RenewalEvidence["action"] = "deliver"
				}
			}
		}
		ev := a.RenewalEvidence
		if ev == nil {
			ev = map[string]any{}
		}
		ev["detail"] = a.Message
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case "renewal_not_extended", "renewal_too_soon", "clock_skew", cause.ClockOffset:
		// Each says in its message what is planned and what a person can do.
		title := "CA asks for another early replacement"
		switch kind {
		case "renewal_not_extended":
			title = "Renewal did not extend certificate validity"
		case "clock_skew":
			title = "Server clock and CA dates disagree"
		case cause.ClockOffset:
			title = "Server clock differs from the CA's"
		}
		ev := a.RenewalEvidence
		if ev == nil {
			ev = map[string]any{}
		}
		ev["detail"] = a.Message
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case cause.HostInspectOnly:
		why := cause.Cause{Code: kind, Evidence: map[string]any{"consumerId": a.ObjectID}}
		return newCause(why, false, "warning"), "warning", "Worker delivery disabled"
	case "host_silent", "worker_lease_unknown":
		title := "Worker lease outcome unknown"
		if kind == "host_silent" {
			title = "Worker is not polling"
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"hostId": a.ObjectID}}, "warning", title
	case cause.CertificateRegistrationUnconfirmed:
		return newCause(cause.Cause{Code: kind}, false, "warning"), "warning", "Connection certificate registration not confirmed"
	case "connection_certificate_expiry":
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{"connectionProfileId": a.ObjectID}}, "warning", "Connection certificate needs renewal"
	case approval.ConditionApproverDisabled:
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", "The approver no longer has global administrator access"
	case "sign_in_certificate_expiry":
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", "Sign-in certificate needs renewal"
	case "notification_failed":
		return &causeView{Code: kind, Severity: "error", Summary: a.Message, Evidence: map[string]any{}}, "error", "Notification delivery failed"
	case cause.DestinationAddressesPending:
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", "Delivery is on hold"
	case cause.NotificationChannelUnusable:
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", "Notification channel needs an edit"
	case "restored", "not_contacted_since_restore", "backup_stale":
		title := map[string]string{"restored": "Restore quarantine", "not_contacted_since_restore": "Device not contacted since restore", "backup_stale": "Backup needed"}[kind]
		return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message, "objectId": a.ObjectID}}, false, "warning"), "warning", title
	}
	return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message}}, false, severity), severity, title
}
