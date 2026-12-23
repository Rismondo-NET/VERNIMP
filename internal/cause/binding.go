package cause

const (
	DeliveryOutcomeUnknown               = "delivery_outcome_unknown"
	ChangeObservedIncomplete             = "change_observed_incomplete"
	RollbackOutcomeUnknown               = "rollback_outcome_unknown"
	RollbackPreviousNotRetained          = "rollback_previous_not_retained"
	LossyRollbackAcknowledgementRequired = "lossy_rollback_acknowledgement_required"
	PriorAtomicUploadUnresolved          = "binding_prior_upload_unresolved"
	AtomicUploadIncomplete               = "binding_upload_confirmed_incomplete"
	ServiceApplyUnknown                  = "service_apply_unknown"
	ServiceApplyNotActivated             = "service_apply_not_activated"
	ServiceApplyWaitStopped              = "service_apply_wait_stopped"
	ServiceApplyBlocked                  = "service_apply_blocked"
	BindingEndpointRequired              = "binding_endpoint_required"
	BindingReadBackOnly                  = "binding_read_back_only"
	BindingNeedsOwnConsumer              = "binding_needs_own_consumer"
	BindingWithoutEndpoint               = "binding_has_no_endpoint"
	BindingNotDelivered                  = "binding_not_delivered"
	BindingNotBound                      = "binding_not_bound"
	BindingEndpointsChanged              = "binding_endpoints_changed"
	DeliveryNeedsAttention               = "delivery_needs_attention"
	DeliveryReviewChanged                = "delivery_review_changed"
	BindingEndpointChanged               = "binding_endpoint_changed"
	BindingUploadNotObserved             = "binding_upload_not_observed"
	BindingUploadReadBackPending         = "binding_upload_read_back_pending"
	BindingChainUnconfirmed              = "binding_chain_unconfirmed"
	UploadReplacedAfterwards             = "binding_upload_replaced_afterwards"
	VerificationPropagationPending       = "verification_propagation_pending"
	RollbackVersionKeyUnavailable        = "rollback_version_key_unavailable"
	VersionKeyUnavailable                = "version_key_unavailable"
	// ServedChangedOutside stops an automatic attempt after a rollback: the
	// system no longer has what the rollback put back.
	ServedChangedOutside = "served_changed_outside"
)

func init() {
	registerFixedSentences(map[string]string{
		DeliveryOutcomeUnknown:               "The result of the change on the system is unknown. Automatic rollback was held back.",
		ServiceApplyNotActivated:             "The certificate change did not take effect. Roll back or preview a new delivery.",
		ServiceApplyWaitStopped:              "An administrator stopped waiting for certificate activation. Roll back or preview a new delivery.",
		BindingReadBackOnly:                  "This binding supports API read-back only. Remove its TLS probe endpoints.",
		BindingNeedsOwnConsumer:              "This service cannot share a consumer with another binding, because a change that the agent holds would stop the other deliveries too. Add another consumer for this host and create the binding there.",
		BindingWithoutEndpoint:               "This binding names no endpoint, so there is nothing to probe; it ends at bound.",
		BindingNotDelivered:                  "No delivery has reached this binding, so there is no version to compare with what its endpoint serves.",
		BindingNotBound:                      "What the endpoint serves was recorded, but the delivery to this binding is not settled at bound, so it is not marked verified.",
		BindingEndpointsChanged:              "The endpoints were changed while they were being probed, so the binding is not marked verified; probe again.",
		DeliveryNeedsAttention:               "The delivery's job did not finish and still needs attention: a probe records what the binding serves and does not close the job.",
		ServedChangedOutside:                 "The certificate selection on the system was changed outside VERNIMP after the last rollback. Nothing was written. Check who changed it, then deliver again.",
		DeliveryReviewChanged:                "The destinations changed after review. No target was written. Review the current certificate bindings before planning another delivery.",
		RollbackPreviousNotRetained:          "Restore the previous certificate and private key on the system using your backup, then check what the system serves.",
		LossyRollbackAcknowledgementRequired: "The certificate used there now cannot be brought back, and nobody agreed to replace it. Nothing was changed.",
		BindingEndpointChanged:               "The identity or published endpoint does not match the expected target, so nothing was written.",
		BindingUploadNotObserved:             "The upload outcome is not confirmed; the configured certificate must be read before another upload.",
		BindingUploadReadBackPending:         "The upload outcome is unknown. VERNIMP checks the selected certificate without sending another upload.",
		BindingChainUnconfirmed:              "The system uses the right certificate, but does not show its complete chain. VERNIMP sent the certificate with its chain again and got no confirmation, so the result is unknown.",
		UploadReplacedAfterwards:             "The system installed the certificate, but uses a different one now. It was not overwritten. Check who changed it, then deliver again.",
		AtomicUploadIncomplete:               "Read-back settled the upload. The delivery did not select the certificate on every binding.",
		RollbackVersionKeyUnavailable:        "The matching, retained private key is not available; no certificate was uploaded.",
		VersionKeyUnavailable:                "The matching, retained private key is not available; no certificate was uploaded.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		ChangeObservedIncomplete: func(c Cause, _ bool) string {
			if c.Evidence["previousSelection"] == true {
				return "After " + text(c.Evidence, "attempts") + " attempts the device still uses the previous certificate."
			}
			return "After " + text(c.Evidence, "attempts") + " attempts only a part of the change is in place on the device."
		},
		ServiceApplyUnknown: func(c Cause, _ bool) string {
			if c.Evidence["observeOnly"] == true {
				return "VERNIMP has not confirmed certificate activation. Check again to read the selected and served certificates, or stop waiting for activation."
			}
			return "The certificate selection is saved, but VERNIMP could not confirm the service restart. Confirm it on the target or authorize one more restart."
		},
		BindingEndpointRequired: func(c Cause, _ bool) string {
			ev := c.Evidence
			if ev["controlChannel"] == true {
				return "This binding changes the certificate of the management connection, and that handover is verified on its endpoint, so it keeps at least one."
			}
			return "This binding kind needs an endpoint, so that what it serves can be verified; it keeps at least one."
		},
		ServiceApplyBlocked: func(c Cause, _ bool) string {
			ev := c.Evidence
			return "Resolve the service restart in job " + text(ev, "jobId") + " before changing this binding."
		},
		RollbackOutcomeUnknown: func(c Cause, _ bool) string {
			return "The restore in rollback job " + text(c.Evidence, "jobId") + " is still unconfirmed. Retry that job before retrying the delivery."
		},
		PriorAtomicUploadUnresolved: func(c Cause, _ bool) string {
			ev := c.Evidence
			job := text(ev, "job")
			if ev["recoveryChecking"] == true {
				return "Delivery is waiting for read-back of job " + job + ". VERNIMP is checking which certificate is selected."
			}
			if ev["recoveryStopped"] == true {
				return "Automatic checks could not confirm the upload in job " + job + ". Retry that job to read the selection again, or open the delivery to see its recovery actions. Once the older operation is settled, preview a new delivery."
			}
			return "Unresolved upload. Retry job " + job + " to read the selection before starting another delivery."
		},
		VerificationPropagationPending: func(c Cause, _ bool) string {
			ev := c.Evidence
			if text(ev, "waitingForPropagation") == "true" {
				return "The target reports the new selection; waiting for the public endpoint to serve it until " + text(ev, "propagationDeadline") + "."
			}
			return "The target reports the new selection, but the serving endpoint has not yet been observed serving it."
		},
	})
}

// endpointSentence says why an address cannot be a verification endpoint.
func endpointSentence(ev map[string]any) string {
	list := map[string]string{
		"device_allow_cidrs": "the production device networks", "staging_device_networks": "the staging device networks",
		"lab_networks": "the lab device networks", "scan_allow_cidrs": "the allowed scan networks",
	}[text(ev, "setting")]
	if list == "" {
		list = "the networks"
	}
	group := "Device networks"
	if text(ev, "setting") == "scan_allow_cidrs" {
		group = "Discovery"
	}
	list += " of this server (Settings > Server settings > " + group + ")"
	switch text(ev, "reason") {
	case "tenant":
		return "The endpoint " + text(ev, "endpoint") + " is outside the networks of this tenant. Use a public address or a network assigned to the tenant."
	case "tenant_name":
		return "The name of the endpoint " + text(ev, "endpoint") + " does not lead to an address that this tenant can use. Check the name, or enter the IP address."
	case "agents_only":
		if text(ev, "endpoint") == "" {
			return "The network of this host is assigned to the tenant for hosts with an agent only, so this server does not connect there."
		}
		return "The network of the endpoint " + text(ev, "endpoint") + " is assigned to this tenant for hosts with an agent only, so this server cannot check it. Use a binding without an endpoint."
	case "unresolved":
		return "The name of the endpoint " + text(ev, "endpoint") + " cannot be resolved, so it cannot be checked against " + list + "."
	case "outside":
		return "The address " + text(ev, "address") + " of the endpoint " + text(ev, "endpoint") + " is outside " + list + "."
	}
	return "The address " + text(ev, "address") + " of the endpoint " + text(ev, "endpoint") + " cannot be probed: " + text(ev, "detail") + "."
}
