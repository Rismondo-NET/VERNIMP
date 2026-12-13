package cause

const (
	PANOSCandidateScope              = "panos_candidate_scope"
	PANOSCommitBusy                  = "panos_commit_busy"
	PANOSMixedPhase                  = "panos_mixed_phase"
	PANOSDuplicateLeaf               = "panos_duplicate_leaf"
	PANOSCommitFailed                = "panos_commit_failed"
	PANOSManagementAddressUnresolved = "panos_management_address_unresolved"
)

func init() {
	registerFixedSentences(map[string]string{
		PANOSCandidateScope: "The PAN-OS candidate journal contains edits that cannot be committed within this delivery's scope.",
		PANOSCommitBusy:     "PAN-OS has a commit in progress or another administrator holds the commit lock.",
		PANOSMixedPhase:     "PAN-OS management and service bindings require separate deliveries.",
		PANOSDuplicateLeaf:  "PAN-OS rejected the versioned import and reports the same leaf under a different name.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		PANOSCommitFailed: func(c Cause, _ bool) string {
			return "PAN-OS commit job " + text(c.Evidence, "commitJobId") + " failed. " + text(c.Evidence, "detail")
		},
		PANOSManagementAddressUnresolved: func(c Cause, _ bool) string {
			return "The HTTPS management address for PAN-OS interface " + text(c.Evidence, "interface") + " could not be established. Use a directly reachable address configured as a literal IP."
		},
	})
}
