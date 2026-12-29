package cause

// RevokedInUse is the condition of a certificate with a revoked version that a
// service still uses.
const RevokedInUse = "revoked_in_use"

// LeakedKey is the condition of a certificate whose leaked private key is still
// valid: a version that has it is neither revoked nor expired.
const LeakedKey = "leaked_key"

// NeedsCorrection reports the causes of a rolled back delivery that another
// attempt would meet again: something has to be changed first.
func NeedsCorrection(code string) bool {
	switch code {
	case DeviceIdentityChanged, DeviceSharedByProfiles, EndpointNotAllowed, VersionExpired,
		DeviceStateChanged, RollbackPreviousNotRetained, LossyRollbackAcknowledgementRequired,
		VersionKeyUnavailable, DiscoveryImportRestricted, ServiceApplyUnknown, ServiceApplyWaitStopped,
		ServiceApplyBlocked, HostIdentityExpired, HostSuspended, HostRevoked, HostInspectOnly,
		WorkerBindingShared, ServiceKeyType, LDAPSHostMismatch, LDAPSCertificateName,
		BindingEndpointRequired, BindingEndpointsChanged, DeliveryReviewChanged, BindingReviewChanged,
		ConnectionChanged, ConsumerEnvironmentMismatch, ServedChangedOutside,
		ACMAuthenticationFailed, ACMPermissionDenied, ACMAccountChanged,
		SecretsInvalidRequest, SecretsAuthentication, SecretsPermission, SecretsScope, SecretsEncryption, SecretsMissing,
		SecretsForeign, SecretsMismatch, SecretsChanged, SecretsPrevious, SecretsSize, SecretsRefused,
		KeyvaultAuthenticationFailed, KeyvaultPermissionDenied,
		KubernetesUntrusted, KubernetesTokenExpired, KubernetesAccessMissing, KubernetesSecretImmutable,
		KubernetesSecretType, VCenterIssuerUntrusted, VCenterCertificateKeyType, VCenterNamesMissing,
		FLYTIMPVersionUnsupported, FLYTIMPHTTPSNotManaged, FLYTIMPNotDirect, FLYTIMPHostnameMismatch,
		FLYTIMPCertificateRefused, STYRIMPVersionUnsupported, STYRIMPHTTPSNotManaged, STYRIMPNotDirect,
		STYRIMPHostnameMismatch, STYRIMPCertificateRefused, NetScalerCertkeyUnsupported:
		return true
	}
	return false
}

// EndsByItself reports the causes of a delivery that stopped before it wrote
// anything and that pass with time. Everything else a system says while it is
// only read is about its settings, and stays with the administrator.
func EndsByItself(code string) bool {
	switch code {
	case DeviceUnreachable, DeviceRateLimited, ACMUnavailable, SecretsUnavailable, KeyvaultUnavailable,
		FLYTIMPBusy, FLYTIMPDeploymentRunning, FLYTIMPInstalling, STYRIMPBusy, STYRIMPDeploymentRunning, STYRIMPInstalling, PANOSCommitBusy,
		HostIdentityExpired, HostSuspended:
		return true
	}
	return false
}

// RedeliveryNote says what happens after a delivery that was rolled back or met
// no answer, by state and, where there is one, by reason. It is "" for unknown ones.
func RedeliveryNote(state, reason string) string {
	if reason != "" {
		state += "/" + reason
	}
	switch state {
	case "scheduled":
		return "VERNIMP delivers again automatically."
	case "exhausted":
		return "The automatic attempts are used up. Correct the cause, then choose Deliver again."
	case "exhausted/retry":
		return "The automatic attempts are used up. Correct the cause, then choose Retry delivery."
	case "off":
		return "Repeating a rolled back delivery is turned off in Renewal policy. Correct the cause, then choose Deliver again."
	case "off/retry":
		return "Continuing a stopped delivery is turned off in Renewal policy. Correct the cause, then choose Retry delivery."
	case "held/window_invalid":
		return "The maintenance window of this system cannot be read. Set it again. Automatic delivery continues then."
	case "held/window_too_short":
		return "The maintenance window of this system is shorter than 15 minutes, so no change fits. Make it longer. Automatic delivery continues then."
	case "held/paused":
		return "Automatic delivery is paused. It continues when you resume it."
	case "held/credential":
		return "The system rejected the credential. Automatic delivery continues after you replace it."
	case "held/unsettled":
		return "Another delivery to this system has not finished. Automatic delivery continues after it."
	case "held/approval":
		return "The next automatic attempt waits for an approval that covers this delivery."
	case "held/host_identity":
		return "The agent of the computer cannot connect or is paused. Automatic delivery continues when it has a valid identity again."
	case "held/inspect_only":
		return "The computer allows inspection only. Automatic delivery continues after you allow delivery."
	case "stopped/revoked":
		return "This version is revoked or its private key leaked, so it is not delivered again. Reissue the certificate."
	case "stopped/bindings_changed":
		return "The places changed after this delivery was approved. Review them, then choose Retry delivery."
	case "stopped/expired":
		return "This version has expired and is not delivered again. Reissue the certificate."
	case "stopped/cause":
		return "Another attempt would fail for the same reason. Correct the cause, then choose Deliver again."
	case "stopped/not_automatic":
		return "This delivery is not repeated automatically. Correct the cause, then choose Deliver again."
	case "stopped/switch_pending":
		return "The certificate of this place was changed. Review the place and deliver it yourself."
	case "stopped/changed_outside":
		return "The certificate selection was changed outside VERNIMP after the rollback. " +
			"Check who changed it, then choose Deliver again."
	case "stopped/restore_not_checked":
		return "The restored certificate could not be checked. Check what the system serves, then choose Deliver again."
	case "stopped/rolled_back_by_administrator":
		return "An administrator rolled this delivery back, so it is not repeated automatically. " +
			"Choose Deliver again when it should be served."
	}
	return ""
}
