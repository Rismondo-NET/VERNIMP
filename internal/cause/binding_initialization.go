package cause

// The first setup of one service binding (initialize_binding job). Codes the
// Windows agent reports keep the agent's text; the server's own refusals have
// codes of their own. None of them says that anything is verified.
const (
	// Reported by the agent for initialize_binding or read in a preflight.
	InitializePending          = "binding_ldaps_initialize_pending"
	InitializeReverted         = "binding_ldaps_initialize_reverted"
	InitializeRecoveryUnproven = "binding_ldaps_initialize_recovery_unproven"
	InitializeReturnUnproven   = "binding_ldaps_initialize_return_unproven"
	InitializeWriteFailed      = "binding_ldaps_initialize_write_failed"
	InitializePrestateChanged  = "binding_initialize_prestate_changed"
	InitializeTargetUnusable   = "binding_initialize_target_unusable"
	InitializeConsentRequired  = "worker_initialize_consent_required"

	// Reasons of a preflight assessment that allows no first setup.
	PreflightMachineStoreUnavailable = "binding_ldaps_machine_store_unavailable"
	PreflightNTDSKeyMissing          = "binding_ldaps_ntds_key_missing"
	PreflightServedNotLocal          = "binding_ldaps_served_not_local"
	PreflightServedKeyUnusable       = "binding_ldaps_served_key_unusable"
	PreflightServedNotEligible       = "binding_ldaps_served_not_eligible"
	PreflightCandidatesPresent       = "binding_ldaps_candidates_present"
	PreflightServedNotTarget         = "binding_ldaps_served_not_target"

	// The server's own refusals and outcomes of a first setup.
	//
	// InitializeKindUnsupported: the place's kind cannot be set up this way.
	// Evidence: binding.
	InitializeKindUnsupported = "binding_initialize_kind_unsupported"
	// InitializeAgentUnsupported: the host's agent does not run the first
	// setup of a binding. Evidence: binding.
	InitializeAgentUnsupported = "binding_initialize_agent_unsupported"
	// InitializeLeafUsage: the certificate does not explicitly allow server
	// authentication. Evidence: binding.
	InitializeLeafUsage = "binding_initialize_leaf_usage"
	// InitializeAdoptOtherLeaf: an adoption names a version other than the
	// leaf that is served. Evidence: binding, baseline, target.
	InitializeAdoptOtherLeaf = "binding_initialize_adopt_other_leaf"
	// InitializeAlreadySelected: the place already selects a certificate;
	// it is changed by ordinary delivery. Evidence: binding, selected.
	InitializeAlreadySelected = "binding_initialize_already_selected"
	// InitializeStateChanged: a fresh read of the place no longer allows the
	// approved intent. Evidence: binding, approved, observed, reason.
	InitializeStateChanged = "binding_initialize_state_changed"
	// InitializeNoRollback: the first setup of a binding is undone only by
	// the agent's own recovery, never by a rollback. Evidence: deployment.
	InitializeNoRollback = "binding_initialize_no_rollback"
	// InitializeNotConfirmed: the target reported the first setup done, but
	// reading it back does not show the pinned certificate. Evidence: binding.
	InitializeNotConfirmed = "binding_initialize_not_confirmed"
)

func init() {
	registerFixedSentences(map[string]string{
		PreflightMachineStoreUnavailable: "The agent could not read Local Computer Personal. Check access to the store on the domain controller, then run the check again.",
		PreflightNTDSKeyMissing:          "The NTDS fingerprint matches port 636, but the agent found no private key link in NTDS Personal. Check the link on the domain controller and run the check again.",
		PreflightServedNotLocal:          "Port 636 serves a certificate that is not in Local Computer Personal, so it cannot be adopted.",
		PreflightServedKeyUnusable:       "The certificate served on port 636 has no working private key in Local Computer Personal, so it cannot be adopted.",
		PreflightServedNotEligible:       "The certificate served on port 636 lacks the controller’s exact DNS name, explicit server authentication or a current validity period, so it cannot be adopted.",
		PreflightCandidatesPresent:       "The domain controller could select a certificate from Local Computer Personal. Check what port 636 serves and which services use these certificates before making changes.",
		PreflightServedNotTarget:         "The chosen version differs from the certificate on port 636. Only the certificate currently served can be adopted.",

		InitializeKindUnsupported:  "First setup is unavailable for this type of place.",
		InitializeAgentUnsupported: "Update the agent on this computer to use first setup. Nothing was sent to the computer.",
		InitializeLeafUsage:        "First setup requires a certificate that explicitly allows server authentication. Nothing was sent to the computer.",
		InitializeAdoptOtherLeaf:   "Adoption keeps the certificate currently served. The selected version differs, so nothing was sent to the computer.",
		InitializeAlreadySelected:  "A certificate is already selected. Use ordinary delivery to replace it.",
		InitializeStateChanged:     "The place changed after approval. No further changes were made. Check LDAPS setup again and review the new result.",
		InitializeNoRollback:       "Rollback is unavailable for first setup. Check the job outcome and the certificate on port 636 before taking further action.",
		InitializeNotConfirmed:     "The computer reported success, but the agent could not confirm the selected certificate. Check NTDS Personal and port 636 before retrying.",
	})
}
