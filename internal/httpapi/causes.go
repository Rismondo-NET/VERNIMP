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

// The recorded failure is historical. Show the next step from the current
// connection without changing the audit trail or exposing profile details.
func (s *Server) credentialGuidance(ctx context.Context, id string, c *causeView) {
	if c == nil || c.Code != cause.CredentialRejected {
		return
	}
	var status, state string
	if err := s.db().QueryRowContext(ctx, `SELECT p.status,j.state FROM deployments d
		JOIN active_consumers con ON con.id=d.consumer_id
		JOIN connection_profiles p ON p.id=con.connection_profile_id
		JOIN jobs j ON j.id=d.job_id WHERE d.id=?`, id).Scan(&status, &state); err != nil || status != store.StatusOK {
		return
	}
	c.Evidence = maps.Clone(c.Evidence)
	c.Evidence["credentialReplaced"] = true
	c.Summary = "The device rejected the previous credential."
	if state == "queued" || state == "running" {
		c.Evidence["retryRunning"] = true
	}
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
func (s *Server) alertCause(ctx context.Context, delivery *alertDelivery, a store.Alert) (c *causeView, severity, title string) {
	kind, rest, _ := strings.Cut(a.Condition, ":")
	title, severity = alertTitles[kind], "error"
	if title == "" {
		title = kind
	}
	if kind == "chain_problem" || kind == "expiring" || kind == cause.DiscoveryExpiring {
		severity = "warning"
	}
	switch kind {
	case cause.IssuanceFailed:
		code, _ := a.RenewalEvidence["profileCause"].(string)
		ev, _ := a.RenewalEvidence["profileEvidence"].(map[string]any)
		switch code {
		case cause.IssuanceAddressRefused, cause.CredentialRejected, cause.DNSProviderAuth, cause.DNSKeyRejected:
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
		if delivery != nil {
			if c = deliveryCause(delivery.deployment, delivery.places); c != nil {
				s.credentialGuidance(ctx, delivery.deployment.ID, c)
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
	case "live_stale", "delivery_window_expiry", "delivery_window_invalid":
		title = map[string]string{
			"live_stale":              "Endpoint check out of date",
			"delivery_window_expiry":  "Maintenance window opens too late",
			"delivery_window_invalid": "Invalid maintenance window",
		}[kind]
		ev := map[string]any{"consumerId": a.ObjectID}
		if rest != "" {
			ev["bindingId"] = rest
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: ev}, "warning", title
	case "not_serving":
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
					return view, severity, alertTitles[kind]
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
	case cause.NameUnreachable:
		return &causeView{Code: kind, Summary: a.Message, Severity: "warning", Evidence: map[string]any{"certificateId": a.ObjectID}},
			"warning", "A CA cannot check a name through this server"
	case cause.HostInspectOnly:
		why := cause.Cause{Code: kind, Evidence: map[string]any{"consumerId": a.ObjectID}}
		return newCause(why, false, "warning"), "warning", "Worker delivery disabled"
	case cause.HostIdentityExpiring, cause.HostIdentityExpired:
		title, severity := "Agent identity expires soon", "warning"
		if kind == cause.HostIdentityExpired {
			title, severity = "Agent identity expired", "error"
		}
		return &causeView{Code: kind, Summary: a.Message, Severity: severity, Evidence: map[string]any{"hostId": a.ObjectID}}, severity, title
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
	case cause.TenantNetworkMissing:
		return &causeView{Code: kind, Severity: severity, Summary: a.Message, Evidence: map[string]any{}}, severity, title
	case cause.NotificationChannelUnusable:
		return &causeView{Code: kind, Severity: "warning", Summary: a.Message, Evidence: map[string]any{}}, "warning", "Notification channel needs an edit"
	case cause.ErasureLedgerInvalid, cause.ErasureWALUnconfirmed, cause.ErasuresAfterBackupUnknown:
		// The sentence says what happened; the alert's message, with the
		// backup time or the reason, follows as a fact.
		title := map[string]string{
			cause.ErasureLedgerInvalid:       "Record of deleted keys needs repair",
			cause.ErasureWALUnconfirmed:      "Deleted key may remain on disk",
			cause.ErasuresAfterBackupUnknown: "Deleted keys may be back after restore",
		}[kind]
		severity = "warning"
		if kind == cause.ErasureLedgerInvalid {
			severity = "error"
		}
		return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message}}, false, severity), severity, title
	case "restored", "not_contacted_since_restore", "backup_stale":
		title := map[string]string{"restored": "Restore quarantine", "not_contacted_since_restore": "Device not contacted since restore", "backup_stale": "Backup needed"}[kind]
		return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message, "objectId": a.ObjectID}}, false, "warning"), "warning", title
	}
	return newCause(cause.Cause{Code: kind, Evidence: map[string]any{"detail": a.Message}}, false, severity), severity, title
}
