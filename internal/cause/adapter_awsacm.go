package cause

const (
	ACMImportUnconfirmed      = "acm_import_unconfirmed"
	ACMRequestRefused         = "acm_request_refused"
	ACMAuthenticationFailed   = "acm_authentication_failed"
	ACMPermissionDenied       = "acm_permission_denied"
	ACMSlotAmbiguous          = "acm_slot_ambiguous"
	ACMSlotUnavailable        = "acm_slot_unavailable"
	ACMARNMissing             = "acm_arn_missing"
	ACMARNOwnedBySlot         = "acm_arn_owned_by_slot"
	ACMAccountChanged         = "acm_account_changed"
	ACMCertificateNotImported = "acm_certificate_not_imported"
	ACMSelectionChanged       = "acm_selection_changed"
	ACMResponseInvalid        = "acm_response_invalid"
	ACMUnavailable            = "acm_unavailable"
	ACMOperationRefused       = "acm_operation_refused"
)

func init() {
	registerFixedSentences(map[string]string{
		ACMImportUnconfirmed:      "The ACM import outcome is unknown. Retry read-back of the original job. If you retire the unresolved slot, preserve its intent and pair a distinct slot under a new approval.",
		ACMRequestRefused:         "The cloud request was refused locally. Check the configured account, vault or region.",
		ACMAuthenticationFailed:   "AWS rejected sign-in. Check the access key, session expiry, STS role and server clock, then test the connection.",
		ACMPermissionDenied:       "AWS refused access. Check the certificate permissions and the STS role trust policy.",
		ACMSlotAmbiguous:          "ACM showed conflicting evidence for the pending import. Review the tagged certificates in AWS.",
		ACMSlotUnavailable:        "VERNIMP could not confirm the stored ACM slot and ARN. Inspect the slot before attempting another delivery.",
		ACMARNMissing:             "ACM could not find the recorded ARN. Review it in AWS before changing the binding.",
		ACMARNOwnedBySlot:         "This ARN belongs to a VERNIMP slot. Use the slot so delivery cannot bypass the original place.",
		ACMAccountChanged:         "The AWS account or region differs from the profile. Check the credential, role and certificate ARN.",
		ACMCertificateNotImported: "The ARN must name an imported ACM certificate before VERNIMP can replace it.",
		ACMSelectionChanged:       "ACM reports a different certificate now. Preview the current selection before attempting another delivery.",
		ACMResponseInvalid:        "AWS did not return consistent certificate or identity metadata. Inspect the certificate and connection.",
		ACMUnavailable:            "The cloud service did not answer the read or sign-in. Check service and network availability.",
		ACMOperationRefused:       "The cloud service refused the certificate operation. Check the certificate configuration and permissions.",
	})
}
