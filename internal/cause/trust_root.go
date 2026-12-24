package cause

// Why a root certificate is not, or cannot be, trusted on a computer. An agent
// reports those from TrustPermissionOff on itself.
const (
	TrustAgentUpdate     = "trust_agent_update"
	TrustAgentAddress    = "trust_agent_address"
	TrustNotReported     = "trust_not_reported"
	TrustNoAnswer        = "trust_no_answer"
	TrustRootExpired     = "trust_root_expired"
	TrustCAsChanged      = "trust_cas_changed"
	TrustPermissionOff   = "trust_permission_off"
	TrustUnsupported     = "trust_unsupported"
	TrustRecordUnclear   = "trust_record_unclear"
	TrustBlocked         = "trust_blocked"
	TrustRootInvalid     = "trust_root_invalid"
	TrustRootDistrusted  = "trust_root_distrusted"
	TrustRootNotUsed     = "trust_root_not_used"
	TrustRootWriteFailed = "trust_root_write_failed"
	TrustRootUnfinished  = "trust_root_unfinished"
)

func init() {
	registerFixedSentences(map[string]string{
		TrustAgentUpdate:     "The agent on this computer is too old to change trusted roots.",
		TrustAgentAddress:    "The address of this computer is in no allowed network.",
		TrustNotReported:     "The agent on this computer has not reported yet.",
		TrustNoAnswer:        "The computer did not answer for 7 days, so VERNIMP stopped waiting.",
		TrustRootExpired:     "The root certificate is not valid now, or its CA does not have it any more.",
		TrustCAsChanged:      "The certificate authorities under this root are not the ones that were confirmed, so VERNIMP stopped the change.",
		TrustPermissionOff:   "This computer does not allow VERNIMP to change its trusted roots.",
		TrustUnsupported:     "On Linux, VERNIMP changes trusted roots only on Debian, Ubuntu, Red Hat Enterprise Linux and systems based on them, with the package ca-certificates installed.",
		TrustRecordUnclear:   "The agent cannot tell which trusted roots VERNIMP added to this computer, because its record is damaged. It changes none of them.",
		TrustBlocked:         "An administrator of this computer stopped all changes by VERNIMP.",
		TrustRootInvalid:     "The agent refused the root certificate. It is not a valid self-signed CA certificate, or it is not the approved one.",
		TrustRootDistrusted:  "The root is in the list of untrusted certificates on this computer.",
		TrustRootNotUsed:     "The computer does not use the root after it was added, so the agent removed it again.",
		TrustRootWriteFailed: "The agent could not change the trusted roots of this computer.",
		TrustRootUnfinished:  "The agent could not confirm the change of the trusted roots. It tries again when it starts or before its next change, once that is allowed.",
	})
}
