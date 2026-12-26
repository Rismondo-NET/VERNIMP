package cause

const (
	ADCSNamePolicy         = "adcs_name_policy"
	ADCSAgent              = "adcs_agent_wait"
	ADCSPending            = "adcs_request_pending"
	ADCSUnknown            = "adcs_request_unknown"
	ADCSDenied             = "adcs_request_denied"
	ADCSInvalidCertificate = "adcs_invalid_certificate"
	ADCSProfileChanged     = "adcs_profile_changed"
	ADCSProfileEnvironment = "adcs_profile_environment"
	ADCSAgentNamePolicy    = "adcs_agent_name_policy"
	ADCSAgentDeviceLimits  = "adcs_agent_device_limits"
	ADCSReplyMissing       = "adcs_submit_reply_missing"
	ADCSReceiptUnavailable = "adcs_receipt_unavailable"
	ADCSRPCNotDispatched   = "adcs_rpc_not_dispatched"
	ADCSLeaseNotUsed       = "adcs_lease_not_used"
	ADCSCAError            = "adcs_ca_error"
	ADCSIssuedOutOfBand    = "adcs_issued_out_of_band"
	ADCSRevoked            = "adcs_request_revoked"
	ADCSListInUse          = "adcs_crl_in_use"
	ADCSListUnknown        = "adcs_crl_unknown"
	ADCSCandidateDenied    = "adcs_candidate_denied"
	ADCSAgentOffline       = "adcs_agent_offline"
	ADCSAgentEnvironment   = "adcs_agent_environment"
	ADCSAgentAddress       = "adcs_agent_address"
	ADCSAgentPlatform      = "adcs_agent_platform"
	ADCSPermissionOff      = "adcs_permission_off"
	ADCSPermissionFile     = "adcs_permission_file_invalid"
	ADCSDeviceOrder        = "adcs_device_order"
	ADCSDeviceRepeated     = "adcs_device_repeated"
	ADCSDeviceClosed       = "adcs_device_closed"
	ADCSAgentUpdate        = "adcs_agent_update"
)

func init() {
	registerFixedSentences(map[string]string{
		ADCSListUnknown:           "VERNIMP could not read a Windows CA revocation list.",
		ADCSListInUse:             "A certificate still in use appears on this Windows CA’s revocation list.",
		ADCSNamePolicy:            "The AD CS profile does not allow a requested DNS name.",
		ADCSAgent:                 "Waiting for the assigned Windows enrollment agent.",
		ADCSPending:               "Waiting for approval at the AD CS CA.",
		ADCSUnknown:               "The AD CS outcome is unknown. Read back the original request.",
		ADCSDenied:                "The AD CS CA denied the request.",
		ADCSInvalidCertificate:    "AD CS returned a certificate that could not be accepted.",
		ADCSProfileChanged:        "The profile was changed while the CA worked on this request. Revoke the certificate at the CA.",
		ADCSProfileEnvironment:    "The AD CS trust anchors do not match the profile environment.",
		ADCSAgentNamePolicy:       "The Windows agent refused a name or usage in the enrollment request.",
		ADCSAgentDeviceLimits:     "The Windows agent has no limits of its own for this request of a SCEP or EST device.",
		ADCSRPCNotDispatched:      "The RPC call did not execute at the CA.",
		ADCSLeaseNotUsed:          "The Windows agent could not use its lease.",
		ADCSCAError:               "AD CS returned an error disposition. Review the request in CA history.",
		ADCSIssuedOutOfBand:       "AD CS marked the request issued out of band. Review the request in CA history.",
		ADCSRevoked:               "AD CS reports that the request was revoked.",
		ADCSCandidateDenied:       "The entered request ID was denied. Verify the original request in CA history.",
		ADCSAgentOffline:          "The Windows agent is not answering.",
		ADCSAgentEnvironment:      "The Windows agent belongs to another environment.",
		ADCSAgentAddress:          "The address of the Windows agent is in no allowed network.",
		ADCSAgentPlatform:         "The agent does not run on Windows.",
		ADCSPermissionOff:         "Certificate requests are not enabled on the Windows agent.",
		ADCSPermissionFile:        "The local file adcs-operations.json on the Windows agent cannot be used.",
		"adcs_pair_not_allowed":   "The local file adcs-operations.json on the Windows agent does not allow this CA and template pair.",
		ADCSDeviceOrder:           "The SCEP or EST profile no longer allows this request, so it was not sent to the CA.",
		ADCSDeviceRepeated:        "The CA already received this certificate request. VERNIMP sends the request of a device only once.",
		ADCSDeviceClosed:          "An administrator closed the request.",
		ADCSAgentUpdate:           "The Windows agent is too old to submit requests of SCEP and EST devices.",
		"adcs_client_unavailable": "The Windows enrollment client is unavailable.",
		"worker_read_only":        "The Windows agent is set to read-only on its computer, so it requests no certificates.",
		"worker_logging_policy":   "The Windows worker logging policy refused enrollment.",
	})
}
