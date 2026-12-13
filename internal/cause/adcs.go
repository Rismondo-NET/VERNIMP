package cause

const (
	ADCSNamePolicy         = "adcs_name_policy"
	ADCSAgent              = "adcs_agent_wait"
	ADCSPending            = "adcs_request_pending"
	ADCSUnknown            = "adcs_request_unknown"
	ADCSDenied             = "adcs_request_denied"
	ADCSInvalidCertificate = "adcs_invalid_certificate"
	ADCSProfileEnvironment = "adcs_profile_environment"
	ADCSAgentNamePolicy    = "adcs_agent_name_policy"
	ADCSReplyMissing       = "adcs_submit_reply_missing"
	ADCSReceiptUnavailable = "adcs_receipt_unavailable"
	ADCSRPCNotDispatched   = "adcs_rpc_not_dispatched"
	ADCSLeaseNotUsed       = "adcs_lease_not_used"
	ADCSCAError            = "adcs_ca_error"
	ADCSIssuedOutOfBand    = "adcs_issued_out_of_band"
	ADCSRevoked            = "adcs_request_revoked"
	ADCSCandidateDenied    = "adcs_candidate_denied"
)

func init() {
	registerFixedSentences(map[string]string{
		ADCSNamePolicy:            "The AD CS profile does not allow a requested DNS name.",
		ADCSAgent:                 "Waiting for the assigned Windows enrollment agent.",
		ADCSPending:               "Waiting for approval at the AD CS CA.",
		ADCSUnknown:               "The AD CS outcome is unknown. Read back the original request.",
		ADCSDenied:                "The AD CS CA denied the request.",
		ADCSInvalidCertificate:    "AD CS returned a certificate that could not be accepted.",
		ADCSProfileEnvironment:    "The AD CS trust anchors do not match the profile environment.",
		ADCSAgentNamePolicy:       "The Windows agent refused a name in the enrollment request.",
		ADCSRPCNotDispatched:      "The RPC call did not execute at the CA.",
		ADCSLeaseNotUsed:          "The Windows agent could not use its lease.",
		ADCSCAError:               "AD CS returned an error disposition. Review the request in CA history.",
		ADCSIssuedOutOfBand:       "AD CS marked the request issued out of band. Review the request in CA history.",
		ADCSRevoked:               "AD CS reports that the request was revoked.",
		ADCSCandidateDenied:       "The entered request ID was denied. Verify the original request in CA history.",
		"adcs_pair_not_allowed":   "The Windows agent does not allow this CA and template pair.",
		"adcs_client_unavailable": "The Windows enrollment client is unavailable.",
		"worker_logging_policy":   "The Windows worker logging policy refused enrollment.",
	})
}
