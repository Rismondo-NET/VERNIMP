package cause

// Refusals of "Secure a system".
const (
	SetupNotAllowed         = "setup_not_allowed"
	SetupObjectRemoved      = "setup_object_removed"
	SetupPlaceTaken         = "setup_place_taken"
	SetupPlaceDiffers       = "setup_place_differs"
	SetupAlreadyOpen        = "setup_already_open"
	SetupChanged            = "setup_changed"
	SetupApprovalLapsed     = "setup_approval_lapsed"
	SetupCertificateExpired = "setup_certificate_expired"
	FirstDeliveryApproval   = "first_delivery_approval"
	FirstDeliveryNotOrdered = "first_delivery_not_ordered"
	FirstDeliveryHeld       = "first_delivery_held"
	SetupDeliveryPaused     = "setup_delivery_paused"
	SetupDeliveryNotStarted = "setup_delivery_not_started"
	SetupNotSeen            = "setup_not_seen"
	// SetupWaits is the alert of a setup that waits for an approval.
	SetupWaits            = "setup_waits"
	SetupIssuerUnsuitable = "setup_issuer_unsuitable"
	SetupKeyDiffers       = "setup_key_differs"
	// SetupServicesUnread: the last inspection does not say everything that a
	// delivery to Exchange can change. SetupCertificateUnused: nothing uses the
	// certificate that was chosen for replacement.
	SetupServicesUnread    = "setup_services_unread"
	SetupCertificateUnused = "setup_certificate_unused"
)

func init() {
	registerFixedSentences(map[string]string{
		SetupNotAllowed: "The person who started this setup may not do this step. A global administrator can continue it. " +
			"An approval that was already given stays valid until it is used, revoked or expires.",
		SetupPlaceTaken:         "VERNIMP already delivers a certificate to this place.",
		SetupPlaceDiffers:       "VERNIMP already delivers this certificate here, with other settings.",
		SetupAlreadyOpen:        "Another setup is already securing this place.",
		SetupChanged:            "The plan was changed. Review it again.",
		SetupApprovalLapsed:     "The approval ended before it was used.",
		SetupCertificateExpired: "The certificate is not valid any more and no order is running.",
		FirstDeliveryNotOrdered: "The certificate has not been ordered yet. Its delivery follows by itself.",
		SetupDeliveryPaused:     "Delivery is paused.",
		SetupDeliveryNotStarted: "The certificate is ready, but its delivery has not started.",
		SetupNotSeen:            "The certificate is installed, but VERNIMP has not seen it at the address.",
	})
	registerSentence(SetupServicesUnread, func(c Cause, _ bool) string {
		return "The last inspection of " + text(c.Evidence, "computer") + " does not list every connector of Exchange that this can change. Check that its agent has version 1.1.48 or later and that the Exchange Management Shell opens there. Then inspect the computer again. " +
			"VERNIMP can change Exchange servers with up to 60 connector ports and send connectors."
	})
	registerSentence(SetupCertificateUnused, func(c Cause, _ bool) string {
		return "By the settings of Exchange on " + text(c.Evidence, "computer") + ", no mail service uses this certificate any more. Inspect the computer, then choose the certificate that is in use now."
	})
	registerSentence(SetupWaits, func(c Cause, _ bool) string {
		name := func(key, other string) string {
			if s, _ := c.Evidence[key].(string); s != "" {
				return s
			}
			return other
		}
		return name("person", "Somebody") + " waits for an approval to secure " + name("system", "a system") + " with the certificate " + name("certificateName", "of the setup") + "."
	})
	registerSentence(FirstDeliveryApproval, func(c Cause, _ bool) string {
		switch c.Evidence["reason"] {
		case "scope_changed":
			return "The certificate was changed after its first delivery was approved. Approve it again."
		case "revoked":
			return "The approval of the first delivery was revoked."
		case "own":
			return "The first delivery needs an approval of its own. It is given with the delivery."
		case "approver_disabled":
			return "Who approved the first delivery is no longer a global administrator. Approve it again."
		}
		return "The first delivery needs your approval."
	})
	registerSentence(SetupIssuerUnsuitable, func(c Cause, _ bool) string {
		ca, _ := c.Evidence["ca"].(string)
		reason, _ := c.Evidence["reason"].(string)
		next := "Choose another certificate authority."
		if name, _ := c.Evidence["certificate"].(string); name != "" {
			next = "Choose another certificate than “" + name + "”, or a new one from another authority."
		}
		return reason + " " + ca + " signs with another kind of key. " + next
	})
	registerSentence(SetupKeyDiffers, func(c Cause, _ bool) string {
		reason, _ := c.Evidence["reason"].(string)
		current, _ := c.Evidence["current"].(string)
		key, _ := c.Evidence["key"].(string)
		name, _ := c.Evidence["certificate"].(string)
		if key == "" && current != "" {
			// Give every incompatible option the same hint in the key menu.
			return reason + " The current certificate uses " + current + "."
		}
		if renewals, _ := c.Evidence["renewals"].(string); renewals != "" {
			return reason + " The one there and “" + name + "” have " + current + ", but its renewals use " + renewals + ". Choose one that matches, or a new certificate."
		}
		if name != "" {
			return reason + " The one there has " + current + ", “" + name + "” has " + key + ". Choose one that matches, or a new certificate."
		}
		return reason + " The one there has " + current + ", the new one would have " + key + "."
	})
	registerSentence(FirstDeliveryHeld, func(c Cause, _ bool) string {
		state, _ := c.Evidence["state"].(string)
		reason, _ := c.Evidence["reason"].(string)
		return RedeliveryNote(state, reason)
	})
	registerSentence(SetupObjectRemoved, func(c Cause, _ bool) string {
		switch c.Evidence["removed"] {
		case "connection":
			return "The system was removed from VERNIMP."
		case "certificate":
			return "The certificate was removed, or this setup may not use it any more."
		case "kind":
			return "VERNIMP does not know this kind of place."
		}
		return "The certificate was taken off this place."
	})
}
