package cause

const (
	UpdateCheckFailed        = "update_check_failed"
	UpdateCheckRateLimited   = "update_check_rate_limited"
	UpdateSignatureInvalid   = "update_signature_invalid"
	UpdateTrustUnavailable   = "update_trust_unavailable"
	UpdateDevelopmentTrust   = "update_development_trust"
	UpdateRequestUnconfirmed = "update_request_unconfirmed"
	UpdatePrepareFailed      = "update_prepare_failed"
	UpdatePrepareInterrupted = "update_prepare_interrupted"
	UpdateDrainFailed        = "update_drain_failed"
	UpdateBackupFailed       = "update_backup_failed"
	UpdateReadinessFailed    = "update_readiness_failed"
	UpdateRecoveryRequired   = "update_recovery_required"
	UpdateForwardRetrying    = "update_forward_retrying"
	UpdateSwitchFailed       = "update_switch_failed"
	UpdateRecoveryResolved   = "update_recovery_resolved"
	UpdateRecoveryAborted    = "update_recovery_aborted"
	UpdateHoldStuck          = "update_hold_stuck"
	UpdateFailed             = "update_failed"
)

func init() {
	registerFixedSentences(map[string]string{
		UpdateCheckFailed:        "The platform could not check GitHub; the previous update candidate is unchanged.",
		UpdateCheckRateLimited:   "GitHub rate limited the update check; retry after the recorded time.",
		UpdateSignatureInvalid:   "The release publisher signature is missing or invalid. Treat this as a possible compromise of the release source; do not install.",
		UpdateTrustUnavailable:   "The server could not load its release trust keys. Treat this as a possible compromise of the release source; do not install.",
		UpdateDevelopmentTrust:   "Managed updates are unavailable while this server trusts development builds. Install the release publisher pins on the server to enable managed updates.",
		UpdateRequestUnconfirmed: "The root updater has not confirmed the request; inspect the updater unit before repeating it.",
		UpdatePrepareFailed:      "The root updater could not obtain a release that matched GitHub's size, SHA-256, tag commit and the package requirements.",
		UpdatePrepareInterrupted: "The updater stopped during preparation; check and prepare the release again.",
		UpdateDrainFailed:        "The daemon did not reach a safe step boundary before the update deadline.",
		UpdateBackupFailed:       "The updater could not confirm that the daemon stopped and a usable pre-update backup was taken.",
		UpdateReadinessFailed:    "The candidate did not become ready with the expected version, instance and CA; the previous release was restored.",
		UpdateRecoveryRequired:   "The updater could not confirm rollback; keep the daemon stopped and, as root, run vernimp-updater recover status to see what can be done.",
		UpdateForwardRetrying:    "The update already switched to the new version, but a later step keeps failing. The updater retries it and keeps renewals, deliveries and worker requests stopped until it succeeds; inspect the updater unit.",
		UpdateSwitchFailed:       "The updater could not switch to the new release or refresh its systemd units. Nothing of the new version had run, so the previous release was kept.",
		UpdateRecoveryResolved:   "An operator chose how to end an update that needed recovery; the previous release was restored from the pre-update backup.",
		UpdateRecoveryAborted:    "An operator ended a failed update whose new release had never started; the previous release runs again on the untouched database, and the update counts as failed.",
		UpdateHoldStuck:          "The update hold has lasted more than an hour, so renewals, deliveries and worker requests are stopped; inspect the updater unit and follow the update runbook.",
		UpdateFailed:             "The last platform update did not complete.",
	})
}
