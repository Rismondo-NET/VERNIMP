package notify

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// explanation is what the console, a message and the webhook say about an alert
// condition: its title, what is wrong and what to do. An empty summary leaves
// it to the cause's sentence. The alert's own message is never sent, since it
// can quote a device or a CA.
//
// The next step names a page as [settings/backup] and a button as {Back up now}.
// catalogue.go puts in the names, and the tests compare them with the console.
type explanation struct{ title, summary, next string }

const (
	nextUnmanaged = "Let VERNIMP manage the certificate, replace it on the computer, or choose {Handled elsewhere}."
	nextFound     = "Open the found certificate. Let VERNIMP manage it or watch the service. If somebody else renews it, choose {Handled elsewhere}."
	nextDelivery  = "Open the system and read why the delivery failed. Correct the cause before retrying a delivery that still needs attention."
	nextEndpoint  = "Open the system and choose {Check live}. Then check the listener and its certificate chain."
	nextBackup    = "Open [settings/backup]. Check free disk space and the last result, then choose {Back up now}."
	nextRetention = "Open [settings/backup] for the backup file and its folder. Check that storage and whether another program changes files there. The alert closes with the next successful cleanup of this folder."
	nextUpdate    = "Open [settings/updates] and read the result. Inspect the updater unit on the server if it does not continue."
	nextCA        = "Open the certificate authority and review its state."
	nextMonitor   = "Open the monitored endpoint and review the certificate it serves."
	nextADCS      = "Open the certificate and review the request in the history of the AD CS CA before requesting again."
	nextTenant    = "Open [settings/tenants]. Check the tenant's database, key and backup, then restart the service."
	nextListener  = "Check that no other service uses the port, or choose another one in [settings/server]. VERNIMP tries again every 30 seconds."
	nextRelease   = "Do not install this release. "
)

// explanations is keyed by the condition without its suffix (the certificate
// or binding after the colon). A key that also names an object type applies to
// that type only. TestEveryRaisedAlertIsExplained fails when a condition that
// the source raises is missing here.
var explanations = map[string]explanation{
	// Certificates.
	"issuance_failed":  {"Issuance failed", "The certificate could not be issued.", "Open the certificate and check the latest order. Correct the cause before retrying an order that still needs attention."},
	"expiring":         {"Certificate expires soon", "The newest certificate version was close to expiry.", "Open the certificate and check why it has not been renewed. Renew it or upload a replacement before it expires."},
	"expiring ended":   {"Certificate has ended", "The newest certificate version had expired.", "Open the certificate and check why it was not renewed. Renew it or upload a replacement."},
	cause.RevokedInUse: {"Revoked certificate still in use", "A revoked certificate is still in use.", "Open the certificate and choose {Renew now}. The alert closes when a check shows the new version."},
	cause.LeakedKey:    {"Leaked key still valid", "A leaked private key is still valid.", "Open the certificate and follow the steps under Replace the leaked key. The alert closes when every version with this key is revoked or expired."},
	"approval_due":     {"Renewal needs approval soon", "The next renewal needs an approval before it can proceed.", "Open the certificate and give the required approval before the renewal is due."},
	"approval_due deliver": {"Automatic delivery needs approval", "Renewal can proceed. Automatic delivery to some of the places needs an approval.",
		"Open the certificate and approve the automatic delivery to its places before the renewal is due."},
	"approval_missing":   {"Approval required", "", "Ask an administrator to review the approval for this action."},
	cause.CAReissueWaits: {"CA reissue waits for an administrator", "", "Open the reissue. If it is paused, resume it. Otherwise approve the certificates whose approval ended, or correct what the page says about a certificate. It then goes on by itself."},
	cause.SetupWaits:     {"Setup waits for an approval", "", "Open the setup, read what it does and choose {Approve}. It then goes on by itself."},
	"renewal_not_extended": {"Renewal did not extend certificate validity", "An automatic renewal did not extend the certificate’s expiry date.",
		"Check the CA subscription. Reissue after repairing this account. If a new account is required, create a CA profile and certificate and review where it is used."},
	"renewal_too_soon": {"CA asks for another early replacement", "The CA asks to replace another certificate after an early replacement already occurred.",
		"Open the certificate and choose {Renew now} if you want this replacement now. Otherwise it is renewed at the ordinary time."},
	"clock_skew": {"Server clock and CA dates disagree", "This server's clock and the dates the CA put in a certificate disagree.", "Check the time synchronisation of the server."},
	cause.NameUnreachable: {"A CA cannot check a name through this server", "A CA cannot check a name of this certificate through this server any more. The next renewal would fail.",
		"Open [settings/dns] and choose {Test} for this name. The result says what to correct."},
	cause.ManualCSRReady: {"Manual renewal CSR ready", "A fresh CSR is ready to download and send to the signing CA.",
		"Open the certificate and choose {Download CSR}. Send it to the signing CA, then choose {Upload signed certificate}."},
	cause.IssuingCARetired:       {"Certificate's issuing CA retired", "The CA that issued this certificate was retired without a successor.", "Create a replacement certificate with an active CA and move its places."},
	cause.ADCSCAError:            {"AD CS rejected the request", "", nextADCS},
	cause.ADCSIssuedOutOfBand:    {"AD CS issued the certificate by hand", "", nextADCS},
	cause.ADCSRevoked:            {"AD CS revoked the request", "", nextADCS},
	cause.ADCSInvalidCertificate: {"AD CS certificate not accepted", "", nextADCS},
	cause.ADCSProfileChanged:     {"AD CS certificate withheld after profile change", "", nextADCS},

	// Deliveries and the endpoints of a consumer, which the console calls a system.
	"deploy_failed": {"Delivery failed", "The certificate delivery failed.", nextDelivery},
	"not_serving":   {"Live verification needs review", "No failed comparison is available for this alert.", nextEndpoint},
	"chain_problem": {"Chain problem", "The address serves the intended certificate, but its chain could not be verified.", nextEndpoint},
	"name_mismatch": {"Certificate does not cover the name", "The address serves the intended certificate, but the certificate does not cover its name.",
		"Open the system. Correct the name of the address or issue a certificate that covers it."},
	cause.UnmanagedExpiring: {"Certificate outside VERNIMP expires soon", "A service on this computer uses a certificate that VERNIMP does not manage, and it expires soon.",
		nextUnmanaged},
	cause.UnmanagedExpiring + " ended": {"Certificate outside VERNIMP has ended", "A service on this computer uses a certificate that VERNIMP does not manage, and it has ended.",
		nextUnmanaged},
	cause.RenewalUnseen: {"Renewal of a certificate cannot be seen", "VERNIMP cannot see whether a service on this computer renewed its certificate, and the last one it saw ends soon or has ended.",
		"Open the computer. If its agent is out of date, update it. Then choose {Inspect now}."},
	cause.FoundExpiring:            {"Found certificate expires soon", "There is a certificate on the network that VERNIMP does not manage, and it expires soon.", nextFound},
	cause.FoundExpiring + " ended": {"Found certificate has ended", "There is a certificate on the network that VERNIMP does not manage, and it has ended.", nextFound},
	"live_stale":                   {"Live check out of date", "No recent live check was available.", "Open the system and check that the address can be reached. Then choose {Check live}."},
	"live_expiring":                {"Served certificate near expiry", "A live check found a certificate that is close to expiry or has expired.", "Open the system and check why it still serves this certificate. Deliver the newest version."},
	"live_expiring ended":          {"Served certificate has ended", "A live check found a certificate that has ended.", "Open the system and check why it still serves this certificate. Deliver the newest version."},
	"delivery_window_expiry": {"Maintenance window opens too late", "A certificate expires before the next maintenance window can admit delivery.",
		"Open the system and choose {Change the maintenance window}, or deliver the certificate now."},
	"delivery_window_expiry blackout": {"Certificate ends before deliveries resume", "A blackout period holds automatic deliveries until after this certificate has ended.",
		"Before the period starts, open the certificate and choose {Renew now}. During the period, open the system and choose {Deliver now}, or end the period."},
	"delivery_window_invalid": {"Invalid maintenance window", "The maintenance window is invalid.", "Open the system and choose {Change the maintenance window}. Automatic delivery of the certificates that follow it waits until the window is correct."},
	"delivery_window_invalid place": {"Invalid maintenance window", "The maintenance window of one certificate on a system is invalid.",
		"Open the system, find the certificate and choose {Change the maintenance window} at its place. Its automatic delivery waits until the window is correct."},
	cause.HostInspectOnly: {"Delivery to this computer is off", "The agent of this system only inspects, so automatic delivery to it is off.", "Open the computer and choose {Allow delivery}, or pause the system."},
	cause.PriorAtomicUploadUnresolved: {"Certificate upload unconfirmed", "An earlier upload to this device ended without a confirmed result. New deliveries wait.",
		"Open the job, check the certificate on the device and record what you found."},

	// Connections and credentials.
	"device_identity": {"A device answers as another device", "",
		"Nothing was written. Check which device answers at this address. If the address is wrong, correct it. If the device was replaced, open the system and choose {This is the replacement}."},
	store.StatusCredentialRejected: {"Credential rejected", "The system rejected the stored credential. VERNIMP does not use it again.",
		"Open this entry in the console and replace its credential. Work that needs it waits until then."},
	store.StatusCredentialRejected + " connection_profile": {"Credential rejected", "The system rejected the stored credential. VERNIMP does not use it again.",
		"Open the connection and choose {Replace credential}. If the system refused it only for a while, choose {Test the stored credential again}. Then resume the deliveries that wait."},
	store.StatusCredentialRejected + " dns_profile": {"Credential rejected", "The system rejected the stored credential. VERNIMP does not use it again.",
		"Open [settings/dns] and choose {Replace credential}. Orders that need this provider wait until then."},
	"connection_certificate_expiry": {"Connection certificate needs renewal", "The certificate this connection signs in with has expired, expires within 30 days or cannot be read.",
		"Open the connection and choose {Prepare a replacement}. Register the new certificate at the target, then activate it."},
	cause.CertificateRegistrationUnconfirmed: {"Connection certificate registration not confirmed", "", "Open the connection and check its certificate registration at the target. Then choose {Test connection}."},
	cause.NotContactedSinceRestore:           {"Device not contacted since restore", "", "Finish the review of the restore. Then open the connection and choose {Test connection}."},

	// Certificate authorities, DNS and the ACME server.
	cause.ClockOffset: {"Server clock differs from the CA's", "This server's clock and the CA's time disagree, or certificates were ordered too often. Unattended renewal may be on hold.",
		"Check the time synchronisation of the server. The page of each certificate says whether its renewal waits."},
	cause.ClockOffset + " orders": {"Renewal paused after recent orders", "Certificates were ordered too often in a short time. Their unattended renewal is on hold.",
		"Renewal continues by itself, as described. If a certificate is needed before then, open it and choose {Renew now}."},
	cause.IssuingCAExpiring:          {"Issuing CA expiry", "The certificate chain of this issuing CA is close to expiry.", "Open the certificate authority and choose {Renew CA certificate} before it signs more certificates."},
	cause.IssuingCAExpiryCheckFailed: {"Issuing CA expiry check failed", "The expiry of this issuing CA could not be checked.", nextCA},
	cause.IssuingCATrustChanged:      {"Certificate authority no longer allowed", "The settings of this server no longer allow this CA in its environment. Its certificates are neither renewed nor delivered.", nextCA},
	cause.ADCSListInUse: {"Revoked certificate still in use", "",
		"Choose {Revocation list…} on the Windows CA. Review the affected certificates and replace them."},
	cause.ADCSListUnknown: {"Windows CA list read failed", "",
		"Choose {Revocation list…} on the Windows CA. Check the addresses and the last read. The server retries automatically."},
	cause.CRLPublicationFailed: {"CRL publication failed", "The revocation list of this issuing CA could not be published.",
		"Open the certificate authority and correct the cause it names. Then choose {Retry CRL publication}."},
	cause.CRLRestoreHold: {"CRL refresh held by restore", "The revocation list of this issuing CA is not refreshed while the restore is under review.",
		"Open [settings/backup], review the restored inventory and choose {Review acknowledgement}."},
	"windows_dns_cleanup_failed": {"DNS record was not removed", "A temporary DNS record for certificate validation could not be removed.", "Open the job and check the Windows DNS server. Remove the record by hand if it remains."},
	"acme_grant_expiring":        {"ACME enrollment grant needs renewal", "The approval for certificate enrollment by this ACME client expires soon or has expired.", "Open the ACME profile and choose {Renew enrollment grant}."},
	"acme_validation_failed":     {"ACME client validation failed", "The ACME server could not validate a name requested by a client.", "Open the ACME profile. Check the client's DNS name, address and challenge response."},
	"scep_grant_expiring": {"SCEP or EST enrollment grant needs renewal", "The approval for certificate enrollment through this SCEP or EST profile expires soon or has expired. Devices get no certificates without it.",
		"Open the profile and approve a new enrollment grant."},
	"scep_intune_certificate": {"Intune app certificate needs replacement", "The certificate with which this SCEP profile signs in to Entra ID expires soon or has expired. Intune devices get no certificates without it.",
		"Open the SCEP profile and choose {Create new certificate}. Then upload the certificate to the app registration in Entra ID."},
	"scep_registration_certificate": {"SCEP registration certificate needs attention", "This SCEP profile cannot use its registration certificate, or the CA has a new CA certificate since. Devices get no certificates, or Windows devices refuse them.",
		"Open the profile. It names the cause. Renew the registration certificate or choose {Choose another certificate}."},
	"scep_acme_withheld": {"Device certificate withheld", "The CA issued a certificate outside the enrollment profile.",
		"Open the certificate and decide whether to revoke it. Orders for these names on this profile are paused. After correcting the CA or template, an administrator can use “Resume enrollment” in Alerts. If the key was compromised, the device needs a new key."},
	"scep_certificate_withheld": {"SCEP or EST profile stopped after a wrong certificate", "The CA issued a certificate that this SCEP or EST profile does not allow, or no longer allowed before the device got it. The device did not receive it, and the profile sends no more requests to the CA.",
		"Open the profile and the certificate it names. Revoke the certificate: at the CA for AD CS, on its page for a VERNIMP CA. Correct the template or the CA. Then choose {Go on} on the profile."},
	"scep_device_proof": {"Intune devices get no certificates", "This SCEP profile has no list of devices, and VERNIMP cannot confirm that only the intended Intune profile can ask for certificates with a device ID.",
		"Open the SCEP profile. It names the one thing that is missing and what settles it."},

	// Agents.
	"host_silent": {"Agent does not contact VERNIMP", "The agent on this computer is not contacting VERNIMP. Deliveries to it wait.", "Check that the computer is running, its agent service is started and it can reach the agent address of this server."},
	// What many silent computers have in common. Their number goes before the title.
	"host_silent refused":   {"computers do not contact VERNIMP", "", "Open [settings/server] and add the network of these computers to the device networks of their environment, or correct their address."},
	"host_silent everybody": {"computers do not contact VERNIMP", "", "Open [settings/server] and check the address and port for agents. Then check the firewall in front of this server."},
	"host_silent network":   {"computers do not contact VERNIMP", "", "Check the connection, the firewall rules and the route between this network and the server."},
	"host_silent several":   {"computers do not contact VERNIMP", "", "Look for what these computers have in common, such as an update, a shutdown or a firewall rule. Check on one of them that the agent service runs."},
	"worker_lease_unknown":  {"Outcome of a step on the computer unknown", "The computer took a step and did not report the outcome. VERNIMP reads the result back before it repeats a change.", "Open the computer and check its connection and last report. Then check the certificate it serves."},
	"trusted_root_failed": {"Trusted root not changed on a computer", "A root certificate could not be added to or removed from the trusted roots of this computer.",
		"Open [settings/ca]. At the certificate authority, choose {Trust on computers} and read the cause. Correct it, then repeat the change."},
	cause.HostSuspended: {"Computer paused after a restore", "", "Open the computer. Compare its key fingerprint with the one shown on the computer, then choose {Compare and resume}."},
	cause.HostIdentityExpiring: {"Agent identity expires soon", "",
		"Check that the computer is running and that its agent service can reach the agent address of this server. The agent then renews by itself."},
	cause.HostIdentityExpired: {"Agent identity expired", "The identity of the agent on this computer has expired. Deliveries to the computer wait.",
		"Open the computer. Its page says what to do: start it again, resume it, or run the current setup on it."},
	cause.HostIdentityCopied: {"Two computers use one key", "Two computers use one key. One goes on, the other showed an older identity and gets nothing.",
		"Open the computer. Find the right computer and switch the other off, for example a cloned or restored virtual machine. If the right one is refused, choose {Compare and resume} afterwards. If you do not know the other computer, remove this one and set it up again with a new key."},
	cause.HostIdentityReturned: {"Computer came back after its identity had ended", "This computer got a new identity although its last one had ended. Work goes on.",
		"Check that somebody switched this computer on again. If nobody did, open the computer and remove it."},
	"linux_receipt_quarantined": {"Rollback receipt set aside on the computer", "The Linux agent found a rollback receipt it cannot read and set it aside.", "Review the quarantined receipt on the computer before you roll back a delivery there."},
	cause.AgentUpdateRetriesExhausted: {"Automatic agent update stopped", "The automatic agent update failed repeatedly and has stopped on this computer.",
		"Open the computer and read the last update result. Correct the cause, then choose {Update the agent} to the version shown."},
	cause.AgentUpdateSlotStalled: {"Agent update without a known result", "An agent update on this production computer ended without a known result and blocks further updates.",
		"Check the agent on the computer. Then open [settings/updates] and choose {Release slot}."},
	cause.AgentUpdateReleaseHalted: {"Production agent rollout halted", "This agent release was stopped for production computers after one of them rolled it back.",
		"Open [settings/updates]. Review the failed update before you choose {Clear halt}."},

	// Discovery and monitoring.
	cause.DiscoveryExpiring:        {"Served certificate expires soon", "The served certificate is close to expiry.", "Open the monitored endpoint and renew or replace the certificate it serves."},
	cause.DiscoveryExpired:         {"Served certificate has expired", "", "Open the monitored endpoint and replace the certificate it serves."},
	cause.DiscoveryWeakKey:         {"Served certificate has a weak key", "", nextMonitor},
	cause.DiscoveryWeakSignature:   {"Served certificate has a weak signature", "", nextMonitor},
	cause.DiscoveryNameMismatch:    {"Served certificate does not cover the name", "", nextMonitor},
	cause.DiscoveryChainIncomplete: {"Endpoint sends an incomplete chain", "", nextMonitor},
	cause.DiscoveryChainUntrusted:  {"Endpoint sends an untrusted chain", "", nextMonitor},
	cause.DiscoverySelfSigned:      {"Endpoint serves a self-signed certificate", "", nextMonitor},
	cause.DeviceUnreachable:        {"Endpoint could not be reached", "The endpoint did not answer a check.", "Check the endpoint's address, its network path and that its TLS service is running. Then choose {Probe now}."},
	cause.MonitorAddressRefused: {"Endpoint not checked", "VERNIMP did not contact the endpoint because its address is outside the networks it may check.",
		"Open the endpoint and choose {Allow this address}, or enter another one. For a host name, add its address to the scan allowlist."},
	cause.DiscoveryScanRefused: {"Endpoint checks are stopped", "The scan allowlist stops all endpoint checks, also those of public addresses.",
		"Open [discovery/sources] and review the scan allowlist. The checks continue at their next scheduled time."},
	cause.EndpointNotObservable:         {"No certificate could be read", "The endpoint answered without a certificate that could be read.", "Check the endpoint's protocol setting and that its TLS service is running."},
	cause.MonitorFingerprintAlternating: {"Endpoint alternates between two certificates", "", "Check whether several servers answer at this address with different certificates."},
	cause.DiscoveryCTExternal:           {"Unknown certificate issuances", "", "Open the CT watch and review the issuances. Acknowledge a certificate once you have accounted for it."},
	cause.DiscoveryCTPollFailed:         {"Certificate Transparency check failed", "", "Open the CT watch and check its source. Then choose {Poll now}."},
	cause.DiscoveryScanFailed:           {"Discovery scan failed", "", "Open [discovery/scan-jobs] and read the last result. Then choose {Run now}."},
	"ssh_check_failed":                  {"SSH check failed", "VERNIMP could not run the SSH check.", "Review the job and run the check again."},
	"ssh_host_key_changed":              {"SSH host key changed", "The host presented a different SSH key. Sign-in stopped.", "Verify the host key on the server before changing the saved fingerprint."},

	// The installation.
	cause.BackupStale:       {"Backup needed", "There is no recent verified backup.", nextBackup},
	cause.BackupRetention:   {"Backup cleanup stopped", "", nextRetention},
	"backup_set_incomplete": {"Backup is incomplete", "A backup is incomplete. At least one database is missing from it.", nextBackup},
	"backup_set_abandoned":  {"Backup was interrupted", "A backup was interrupted and discarded. The next backup starts from the beginning.", nextBackup},
	cause.Restored:          {"Restore quarantine", "", "Open [settings/backup], review the restored inventory and choose {Review acknowledgement}."},
	cause.DiskSpace: {"Server disk space is low", "The server is running out of disk space. When the disk is full, nothing can be saved or renewed.",
		"Free space on the server or enlarge the volume. The alert closes by itself once enough space is free."},
	cause.ErasureLedgerInvalid:       {"Record of deleted keys needs repair", "", "Restore the latest intact copy of the record as described in the runbook under Certificate key erasure."},
	cause.ErasureWALUnconfirmed:      {"Deleted key may remain on disk", "", "VERNIMP tries again at the next start. If the alert stays open, check for other programs reading the database."},
	cause.ErasuresAfterBackupUnknown: {"Deleted keys may be back after restore", "", "Check your records for certificates deleted since the backup before you acknowledge the restore."},
	"pass_panicked": {"Background task failed", "A background task ended with an internal error, or was stopped after 15 minutes. VERNIMP tries again with growing waits. Everything else goes on.",
		"Open the alert. It names the task. Report an internal error from the log of the service. The alert closes when the task has run again without an error."},
	"audit_chain": {"Audit log does not verify", "The audit chain could not be verified against its stored history.",
		"Stop making changes and compare the audit log with a verified backup. Follow the runbook."},
	cause.TenantNetworkMissing: {"Network not assigned to this tenant", "", "Ask the platform administrator to assign the network to this tenant, or change the address. The alert closes by itself."},
	"tenant_audit_chain":       {"Tenant audit log does not verify", "The audit chain of this tenant could not be verified.", "Restore a verified copy of the tenant and restart the service. Follow the runbook."},
	cause.TenantUnavailable:    {"Tenant is closed", "This tenant is closed: it failed its startup checks or could not save a change.", nextTenant},
	cause.TenantFilesRemain:    {"Files of a deleted tenant remain", "The files of this deleted tenant could not be removed from the server.", nextTenant},
	store.ConditionDeviceClaimed: {"Device belongs to another tenant", "This tenant tried to use a device that already belongs to another tenant. The request was refused.",
		"Check which tenant manages the device before you change its connection."},
	"console_certificate":        {"Console certificate needs attention", "The server could not renew its console certificate.", "Open [settings/address] and check the console certificate."},
	"console_names":              {"Console names without a certificate", "The console is opened under a name that its certificate does not cover.", "Open [settings/address] and assign a certificate that covers every name."},
	"validation_listener_closed": {"Validation listener is closed", "The server could not open its validation listener. Certificates that a CA validates through it are not renewed.", nextListener},
	"listener_names_waiting": {"Names wait for permission", "A tenant needs permission for names that a CA checks through this server. The certificates wait until then.",
		"Open [settings/installation] and allow or refuse each name, or allow a domain with all names below it. The certificates continue by themselves."},
	"console_certificate_places": {"Console certificate is also used elsewhere", "Other systems receive the certificate of the console and each of its new keys since before the update.",
		"Open [settings/installation]. Under Console certificates, keep or remove the permit of each system."},
	"est_listener_closed": {"EST listener is closed", "The server could not open its EST listener. Devices cannot enroll or renew through EST.", nextListener},
	"server_settings_not_applied": {"Saved server settings are not used", "The server uses values of its configuration file in place of values that were saved in the console.",
		"Open [settings/server]. Each setting that is not used says why. Save it again, or go back to the start value. After a restore, choose {Decide}."},
	"listener_full": {"Listener is full", "A listener of the server closed new connections, because too many were open in total or from one private address.",
		"Look in the firewall log for a client that opens many connections to this port, and block it. The alert closes after 10 minutes without a closed connection."},
	"sign_in_certificate_expiry": {"Sign-in certificate needs renewal", "The certificate for sign-in with Microsoft expires soon or cannot be read. Sign-in stops when it expires.",
		"Open [settings/signin] and choose {Prepare a replacement}. Register the new certificate in Entra, test it and activate it."},
	ConditionFailed: {"Notification delivery failed", "The notification channel could not confirm delivery.",
		"Open [settings/notifications]. Check the channel settings and choose {Send a test message} before relying on it again."},
	"report_held": {"Report waits for an explanation", "The report names an interruption, but not its cause. It is sent as soon as somebody enters the cause.",
		"Open the report and choose {Explain the cause}."},
	"report_not_sent": {"Report was not sent", "VERNIMP could not send this report, or does not know whether the mail server took it.", "Open the report. It says what went wrong. Correct that, then choose {Send again}."},
	"approver_disabled": {"The approver no longer has global administrator access", "The approver no longer has global administrator access. The standing approval stays in force.",
		"Open [approvals]. Ask a global administrator to replace or revoke the grant."},
	cause.UpdateCheckFailed:      {"Update check failed", "The daily check for a new version failed.", "Open [settings/updates] and choose {Check again}. Check the server's access to GitHub if it fails again."},
	cause.UpdateFailed:           {"Platform update failed", "", nextUpdate},
	cause.UpdateForwardRetrying:  {"Update is stuck after switching versions", "", nextUpdate},
	cause.UpdateHoldStuck:        {"Update hold has not ended", "", nextUpdate},
	cause.UpdateSignatureInvalid: {"Release signature is not valid", "", nextRelease + "Compare it with the publisher's announcement and report the finding."},
	cause.UpdateTrustUnavailable: {"Release trust keys could not be read", "", nextRelease + "Check the release trust keys on the server."},
}

// systemObjects names the parts of the installation that alerts are about and
// the page that shows each of them.
var systemObjects = map[string][2]string{
	"audit":            {"Audit log", "history"},
	"backup":           {"Backup", "settings/backup"},
	"console":          {"Console address", "settings/address"},
	"destinations":     {"Notification channels", "settings/notifications"},
	"http_validation":  {"HTTP-01 listener", "settings/server/listeners"},
	"est":              {"EST listener", "settings/server/listeners"},
	"server_settings":  {"Server settings", "settings/server"},
	"listener_names":   {"Validation listener", "settings/installation"},
	"console_places":   {"Console certificate", "settings/installation"},
	"erasures":         {"Record of deleted keys", "settings/backup"},
	"platform_updates": {"Platform updates", "settings/updates"},
	"restore":          {"Restore", "settings/backup"},
	"storage":          {"Server storage", "alerts"},
	"tenant_networks":  {"Networks of this tenant", "alerts"},
	"tls_validation":   {"TLS-ALPN-01 listener", "settings/server/listeners"},
}

// objectWord is what the text of a message calls a type of object. The plural
// stands in a subject line.
type words struct{ one, plural string }

var objectWords = map[string]words{
	"acme_profile_account": {"ACME profile", "ACME profiles"},
	"agent_release":        {"Agent release", "agent releases"},
	"approval":             {"Approval", "approvals"},
	"ca_profile":           {"Certificate authority", "certificate authorities"},
	"ca_reissue":           {"Replacement", "replacements"},
	"certificate":          {"Certificate", "certificates"},
	"connection_profile":   {"Connection", "connections"},
	"consumer":             {"System", "systems"},
	"customer_report":      {"Report", "reports"},
	"deployment":           {"Delivery", "deliveries"},
	"discovery_ct_watch":   {"CT watch", "CT watches"},
	"discovery_scan_job":   {"Scan job", "scan jobs"},
	"discovery_ssh_host":   {"SSH inventory host", "SSH inventory hosts"},
	"dns_profile":          {"DNS provider", "DNS providers"},
	"dns_record":           {"DNS record", "DNS records"},
	"found_certificate":    {"Found certificate", "found certificates"},
	"job":                  {"Job", "jobs"},
	"monitored_endpoint":   {"Monitored endpoint", "monitored endpoints"},
	"notification_channel": {"Notification channel", "notification channels"},
	"release":              {"Release", "releases"},
	"request":              {"Request", "requests"},
	"scep_profile":         {"Enrollment profile", "enrollment profiles"},
	"sign_in":              {"Sign-in", "sign-in alerts"},
	"system":               {"VERNIMP", "alerts"},
	"system_setup":         {"Setup", "setups"},
	"tenant":               {"Tenant", "tenants"},
	"worker_host":          {"Computer", "computers"},
}

func objectWord(kind string) string {
	if w := objectWords[kind]; w.one != "" {
		return w.one
	}
	return strings.ReplaceAll(kind, "_", " ")
}

func (w words) many() string {
	if w.plural == "" {
		return "alerts"
	}
	return w.plural
}

// thing is what is known about an alert's object: its name, the page that shows
// it, and whether it was removed. An object that is gone keeps its ID as name.
type thing struct {
	name, route string
	removed     bool
}

// objectQueries reads the name of an object and whether it was removed. They
// name the columns that already say so; other objects are gone with their row.
var objectQueries = map[string]string{
	"certificate":          `SELECT name||CASE archived WHEN 1 THEN ' (archived)' ELSE '' END,'',0 FROM certificates WHERE id=?`,
	"consumer":             `SELECT COALESCE(removed_name,name),'',removed_name IS NOT NULL FROM consumers WHERE id=?`,
	"deployment":           `SELECT c.name||' on '||COALESCE(u.removed_name,u.name),'',0 FROM deployments d JOIN certificates c ON c.id=d.certificate_id JOIN consumers u ON u.id=d.consumer_id WHERE d.id=?`,
	"connection_profile":   `SELECT name,'',0 FROM connection_profiles WHERE id=?`,
	"notification_channel": `SELECT name,'',deleted FROM notification_channels WHERE id=?`,
	"customer_report":      `SELECT customer,'',0 FROM customer_reports WHERE id=?`,
	"discovery_ct_watch":   `SELECT domain,'',0 FROM discovery_ct_watches WHERE id=?`,
	"monitored_endpoint":   `SELECT name,'',0 FROM monitored_endpoints WHERE id=?`,
	"worker_host":          `SELECT COALESCE(NULLIF(display_name,''),hostname),'',deleted_ms IS NOT NULL FROM worker_hosts WHERE id=?`,
	"ca_profile":           `SELECT name,source,0 FROM ca_profiles WHERE id=?`,
	"dns_profile":          `SELECT name,'',0 FROM dns_profiles WHERE id=?`,
	"dns_record":           `SELECT name,dns_profile_id,0 FROM dns_records WHERE id=?`,
	"acme_profile_account": `SELECT name,'',0 FROM acmes_profiles WHERE id=?`,
	"scep_profile":         `SELECT name,'',0 FROM scep_profiles WHERE id=?`,
	"discovery_scan_job":   `SELECT name,'',0 FROM discovery_scan_jobs WHERE id=?`,
	"discovery_ssh_host":   `SELECT json_extract(settings,'$.name'),'',0 FROM discovery_ssh_hosts WHERE id=?`,
	"ca_reissue":           `SELECT 'Replacement of certificates','',0 FROM ca_reissues WHERE id=?`,
	"system_setup":         `SELECT p.name,'',0 FROM system_setups s JOIN connection_profiles p ON p.id=s.connection_profile_id WHERE s.id=?`,
	"tenant":               `SELECT ` + store.TenantTitle + `,'',0 FROM tenants WHERE id=?`,
	"job": `SELECT c.name,'',0 FROM jobs j LEFT JOIN deployments d ON d.id=j.subject_id
		JOIN certificates c ON c.id=COALESCE(d.certificate_id,j.subject_id) WHERE j.id=?`,
	"approval": `SELECT COALESCE(c.name,(SELECT p.name FROM json_each(a.objects) o JOIN (SELECT 'acme_profile' AS kind,id,name FROM acmes_profiles UNION ALL SELECT 'scep_profile',id,name FROM scep_profiles) p
		ON p.id=json_extract(o.value,'$.id') AND p.kind=json_extract(o.value,'$.type') LIMIT 1),'Approval'),'',0 FROM approvals a LEFT JOIN certificates c ON c.id=a.certificate_id WHERE a.id=?`,
}

// describeObject finds the name of an alert's object and the page that shows
// it. The page of an object that is gone is still named, for a message that is
// on its way when the object goes.
func describeObject(ctx context.Context, q store.Querier, o Object, detail map[string]any) (thing, error) {
	id, extra := o.ID, ""
	if o.Type == "acme_profile_account" {
		id, _, _ = strings.Cut(o.ID, "/")
	}
	t := thing{name: o.ID}
	if query := objectQueries[o.Type]; query != "" {
		var name string
		err := q.QueryRowContext(ctx, query, id).Scan(&name, &extra, &t.removed)
		if errors.Is(err, sql.ErrNoRows) {
			t.removed, err = true, nil
		}
		if err != nil {
			return t, err
		}
		if name != "" {
			t.name = name
		}
	}
	path, query := url.PathEscape(id), url.QueryEscape(id)
	switch o.Type {
	case "certificate":
		t.route = "certificates/" + path
	case "consumer":
		t.route = "consumers/" + path
	case "deployment":
		t.route = "deployments/" + path
	case "connection_profile":
		t.route = "consumers/connections/" + path
	case CustomerReport:
		t.route = "reports/" + path
	case "approval":
		t.route = "approvals"
	case "notification_channel":
		t.route = "settings/notifications/" + path
	case "discovery_ct_watch":
		t.route = "discovery/ct-watches/" + path
	case "monitored_endpoint":
		t.route = "discovery/monitored-endpoints/" + path
	case "worker_host":
		t.route = "hosts/" + path
	case "job":
		t.route = "jobs/" + path
	case "ca_profile":
		t.route = "settings/ca?profile=" + query
		if extra == store.CASourceVernimp {
			t.route = "settings/ca/vernimp/" + path
		}
	case "dns_profile":
		t.route = "settings/dns?profile=" + query
	case "dns_record":
		t.route = "settings/dns?profile=" + url.QueryEscape(extra)
		if job := stringField(detail, "job"); idPattern.MatchString(job) {
			t.route = "jobs/" + url.PathEscape(job)
		}
	case "acme_profile_account":
		t.route = "settings/acme/" + path
	case "scep_profile":
		t.route = "settings/scep/" + path
	case "discovery_ssh_host":
		t.route = "discovery/ssh-hosts/" + path
	case "discovery_scan_job":
		t.route = "discovery/scan-jobs"
	case "found_certificate":
		// The alert names the certificate and the find to open.
		sighting, name := stringField(detail, "sighting"), stringField(detail, "certificateName")
		if name != "" {
			t.name = name
		}
		if t.route = "alerts"; sighting != "" {
			t.route = "discovery/sightings/" + url.PathEscape(sighting)
		}
	case "ca_reissue":
		t.route = "certificates/replace/" + path
	case "system_setup":
		t.route = "secure/" + path
	case "tenant":
		t.route = "settings/tenants"
	case "sign_in":
		t.name, t.route = "Sign-in with Microsoft", "settings/signin"
	case "release":
		// The ID is the repository and GitHub's number of the release.
		t.name, t.route = "VERNIMP release", "settings/updates"
	case "agent_release":
		version, _, _ := strings.Cut(o.ID, " ")
		t.name, t.route = "Agent "+version, "settings/updates"
	default:
		t.route = "alerts"
		if known, ok := systemObjects[o.ID]; ok && o.Type == "system" {
			t.name, t.route = known[0], known[1]
		} else if task, ok := strings.CutPrefix(o.ID, "task:"); ok && o.Type == "system" {
			t.name = "Task: " + task
		}
	}
	return t, nil
}
