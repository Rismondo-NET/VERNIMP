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

// explanation is what a notification says about an alert condition: what is
// wrong and what to do. An empty summary leaves it to the cause's sentence.
// The alert's own message is never sent, since it can quote a device or a CA.
type explanation struct{ summary, next string }

const (
	nextDelivery = "Open the consumer, read the cause of the latest delivery and correct it. Then retry the delivery."
	nextEndpoint = "Open the consumer and run the endpoint check again. Then check the listener and its certificate chain."
	nextBackup   = "Open Settings, Backup. Check free disk space and the last result, then run a backup."
	nextUpdate   = "Open Settings, Updates and read the result. Inspect the updater unit on the server if it does not continue."
	nextCA       = "Open the certificate authority in Settings and review its state."
	nextMonitor  = "Open the monitored endpoint and review the certificate it serves."
	nextADCS     = "Open the certificate and review the request in the history of the AD CS CA before requesting again."
	nextTenant   = "Open Settings, Tenants. Check the tenant's database, key and backup, then restart the service."
)

// explanations is keyed by the condition without its suffix (the certificate
// or binding after the colon). TestEveryRaisedAlertIsExplained fails when a
// condition that the source raises is missing here.
var explanations = map[string]explanation{
	// Certificates.
	"issuance_failed": {"The certificate could not be issued.", "Open the certificate, read the cause of the failed order and correct it. An automatic renewal is tried again while the certificate is valid. Retry the order if you do not want to wait."},
	"expiring":        {"The newest certificate version is close to expiry.", "Open the certificate and check why it has not been renewed. Renew it or upload a replacement before it expires."},
	"approval_due":    {"The next renewal needs an approval before it can proceed.", "Open the certificate and give the required approval before the renewal is due."},
	"approval_missing": {"",
		"Open the console and give an approval covering the named work."},
	"renewal_not_extended":       {"The last automatic renewal did not extend the certificate’s expiry date.", "Check the CA subscription. Reissue after repairing this account. If a new account is required, create a CA profile and certificate and review the bindings."},
	"renewal_too_soon":           {"The CA asks to replace another certificate after an early replacement already occurred.", "Use force renewal if this replacement is wanted."},
	"clock_skew":                 {"This server's clock and the dates the CA put in a certificate disagree.", "Check the time synchronisation of the server."},
	cause.NameUnreachable:        {"A CA cannot check a name of this certificate through this server any more. The next renewal would fail.", "Open Settings, DNS providers and test the name. The result says what to correct."},
	cause.ManualCSRReady:         {"A fresh CSR is ready to download and send to the signing CA.", "Open the certificate, download its CSR, and upload the signed certificate and chain."},
	cause.IssuingCARetired:       {"The CA that issued this certificate was retired without a successor.", "Create a replacement certificate with an active CA and move its bindings."},
	cause.ADCSCAError:            {"", nextADCS},
	cause.ADCSIssuedOutOfBand:    {"", nextADCS},
	cause.ADCSRevoked:            {"", nextADCS},
	cause.ADCSInvalidCertificate: {"", nextADCS},

	// Deliveries and the endpoints of a consumer.
	"deploy_failed":                   {"The certificate delivery failed.", nextDelivery},
	"not_serving":                     {"", nextEndpoint},
	"chain_problem":                   {"The endpoint serves the intended certificate, but its chain could not be verified.", nextEndpoint},
	"name_mismatch":                   {"The endpoint serves the intended certificate, but the certificate does not cover its name.", "Open the consumer. Correct the endpoint's name or issue a certificate that covers it."},
	"live_stale":                      {"The last endpoint check is missing or out of date.", "Open the consumer and check that the endpoint can be reached. Then run the check again."},
	"live_expiring":                   {"The last observed certificate is close to expiry or has expired.", "Open the consumer and check why it still serves this certificate. Deliver the newest version."},
	"delivery_window_expiry":          {"A certificate expires before the next maintenance window can admit delivery.", "Open the consumer and move its maintenance window, or deliver the certificate now."},
	"delivery_window_invalid":         {"The maintenance window is invalid.", "Open the consumer and correct its maintenance window. Automatic delivery waits until then."},
	cause.HostInspectOnly:             {"The host of this consumer only inspects, so automatic delivery to it is off.", "Open the host and switch it to delivery, or pause the consumer."},
	cause.PriorAtomicUploadUnresolved: {"An earlier upload to this device ended without a confirmed result. New deliveries wait.", "Open the job, check the certificate on the device and record what you found."},

	// Connections and credentials.
	"device_identity":                        {"", "Check which device answers at this address before you accept the change or correct the connection."},
	store.StatusCredentialRejected:           {"The system rejected the stored credential. VERNIMP does not use it again.", "Open this entry in the console and replace its credential. Work that needs it waits until then."},
	"connection_certificate_expiry":          {"The certificate this connection signs in with has expired, expires within 30 days or cannot be read.", "Open the connection, prepare a replacement certificate, register it at the target and activate it."},
	cause.CertificateRegistrationUnconfirmed: {"", "Open the connection and check its certificate registration at the target. Then run the connection check again."},
	cause.NotContactedSinceRestore:           {"", "Review the restored inventory in Settings, Backup. Then test the connection."},

	// Certificate authorities, DNS and the ACME server.
	cause.ClockOffset:                {"This server's clock and the CA's time disagree, or certificates were ordered too often. Unattended renewal may be on hold.", "Check the time synchronisation of the server. The alert names the certificates that wait."},
	cause.IssuingCAExpiring:          {"The certificate chain of this issuing CA is close to expiry.", "Open the certificate authority and renew it before it signs more certificates."},
	cause.IssuingCAExpiryCheckFailed: {"The expiry of this issuing CA could not be checked.", nextCA},
	cause.IssuingCATrustChanged:      {"The trust anchors of this issuing CA no longer match its environment. Issuance and delivery are on hold.", nextCA},
	cause.CRLPublicationFailed:       {"The revocation list of this issuing CA could not be published.", nextCA},
	cause.CRLRestoreHold:             {"The revocation list of this issuing CA is not refreshed while the restore is under review.", "Review the restored inventory in Settings, Backup and acknowledge the restore."},
	"windows_dns_cleanup_failed":     {"A temporary DNS record for certificate validation could not be removed.", "Open the job and check the Windows DNS server. Remove the record by hand if it remains."},
	"acme_grant_expiring":            {"The approval for certificate enrollment by this ACME client expires soon or has expired.", "Open the ACME profile and approve a new enrollment grant."},
	"acme_validation_failed":         {"The ACME server could not validate a name requested by a client.", "Open the ACME profile. Check the client's DNS name, address and challenge response."},
	"scep_grant_expiring":            {"The approval for certificate enrollment through this SCEP or EST profile expires soon or has expired. Devices get no certificates without it.", "Open the profile and approve a new enrollment grant."},
	"scep_intune_certificate":        {"The certificate with which this SCEP profile signs in to Entra ID expires soon or has expired. Intune devices get no certificates without it.", "Open the SCEP profile and choose Create new certificate. Then upload the certificate to the app registration in Entra ID."},
	"scep_registration_certificate":  {"This SCEP profile cannot use its registration certificate, or the CA has a new CA certificate since. Devices get no certificates, or Windows devices refuse them.", "Open the profile. It names the cause. Renew the registration certificate or choose another one."},

	"scep_certificate_withheld": {"AD CS issued a certificate that this SCEP or EST profile does not allow. The device did not receive it, and the profile sends no more requests to the CA.", "Open the profile. Revoke the certificate it names at the CA, correct the template or the profile, and let it go on."},

	// Agents.
	"host_silent":                     {"The agent on this host is not contacting VERNIMP. Deliveries to it wait.", "Check that the host is running, its agent service is started and it can reach the agent address of this server."},
	"worker_lease_unknown":            {"The host took a step and did not report the outcome. VERNIMP reads the result back before it repeats a change.", "Open the host and check its connection and last report. Then check the certificate it serves."},
	cause.HostSuspended:               {"", "Open the host. Compare its key fingerprint with the one shown on the host, then reinstate it."},
	cause.HostIdentityExpiring:        {"", "Check that the host is running and that its agent service can reach the agent address of this server. The agent then renews by itself. Reinstate the host if it is paused."},
	cause.HostIdentityExpired:         {"The identity of the agent on this host has expired. Deliveries to the host wait.", "Enroll the host again and confirm it. Then switch it back to delivery if it delivered certificates before."},
	"linux_receipt_quarantined":       {"The Linux agent found a rollback receipt it cannot read and set it aside.", "Review the quarantined receipt on the host before you roll back a delivery there."},
	cause.AgentUpdateRetriesExhausted: {"The automatic agent update failed repeatedly and has stopped on this host.", "Open the host, read the last update result and start the update again after correcting it."},
	cause.AgentUpdateSlotStalled:      {"An agent update on this production host ended without a known result and blocks further updates.", "Check the agent on the host, then release its update slot on the host page."},
	cause.AgentUpdateReleaseHalted:    {"This agent release was stopped for production hosts after a host rolled it back.", "Open Settings, Updates. Review the failed update before you clear the halt."},

	// Discovery and monitoring.
	cause.DiscoveryExpiring:             {"The served certificate is close to expiry.", "Open the monitored endpoint and renew or replace the certificate it serves."},
	cause.DiscoveryExpired:              {"", "Open the monitored endpoint and replace the certificate it serves."},
	cause.DiscoveryWeakKey:              {"", nextMonitor},
	cause.DiscoveryWeakSignature:        {"", nextMonitor},
	cause.DiscoveryNameMismatch:         {"", nextMonitor},
	cause.DiscoveryChainIncomplete:      {"", nextMonitor},
	cause.DiscoveryChainUntrusted:       {"", nextMonitor},
	cause.DiscoverySelfSigned:           {"", nextMonitor},
	cause.DeviceUnreachable:             {"", "Check the endpoint's address, its network path and that its TLS service is running."},
	cause.EndpointNotObservable:         {"The endpoint answered without a certificate that could be read.", "Check the endpoint's protocol setting and that its TLS service is running."},
	cause.MonitorFingerprintAlternating: {"", "Check whether several servers answer at this address with different certificates."},
	cause.DiscoveryCTExternal:           {"", "Open the CT watch and review the issuances. Acknowledge a certificate once you have accounted for it."},
	cause.DiscoveryCTPollFailed:         {"", "Open the CT watch and check its source. Then poll again."},
	cause.DiscoveryScanFailed:           {"", "Open the scan jobs in Discovery and read the last result. Then run the scan again."},

	// The installation.
	cause.BackupStale:                {"There is no recent verified backup.", nextBackup},
	"backup_set_incomplete":          {"The last backup is incomplete. At least one database is missing from it.", nextBackup},
	"backup_set_abandoned":           {"A backup was interrupted and discarded. The next backup starts from the beginning.", nextBackup},
	cause.Restored:                   {"", "Open Settings, Backup. Review the restored inventory and acknowledge the restore."},
	cause.DiskSpace:                  {"The server is running out of disk space. When the disk is full, nothing can be saved or renewed.", "Free space on the server or enlarge the volume. The alert closes by itself within a minute."},
	cause.ErasureLedgerInvalid:       {"", "Restore the latest intact copy of the record as described in the runbook under Certificate key erasure."},
	cause.ErasureWALUnconfirmed:      {"", "VERNIMP tries again at the next start. If the alert stays open, check for other programs reading the database."},
	cause.ErasuresAfterBackupUnknown: {"", "Check your records for certificates deleted since the backup before you acknowledge the restore."},
	"audit_chain":                    {"The audit chain could not be verified against its stored history.", "Stop making changes and compare the audit log with a verified backup. Follow the runbook."},
	cause.TenantNetworkMissing:       {"", "Ask the platform administrator to assign the network to this tenant, or change the address. The alert closes by itself."},
	"tenant_audit_chain":             {"The audit chain of this tenant could not be verified.", "Restore a verified copy of the tenant and restart the service. Follow the runbook."},
	"tenant_unavailable":             {"This tenant is closed: it failed its startup checks or could not save a change.", nextTenant},
	"device_claimed_by_other_tenant": {"This tenant tried to use a device that already belongs to another tenant. The request was refused.", "Check which tenant manages the device before you change its connection."},
	"console_certificate":            {"The server could not renew its console certificate.", "Open Settings, Server address and check the console certificate."},
	"console_names":                  {"The console is opened under a name that its certificate does not cover.", "Open Settings, Server address and assign a certificate that covers every name."},
	"validation_listener_closed":     {"The server could not open its validation listener. Certificates that a CA validates through it are not renewed.", "Check that no other service uses the port and that VERNIMP may open it. VERNIMP tries again every 30 seconds."},
	"est_listener_closed":            {"The server could not open its EST listener. Devices cannot enroll or renew through EST.", "Check that no other service uses the port and that VERNIMP may open it. VERNIMP tries again every 30 seconds."},
	"listener_full":                  {"A listener of the server closed new connections, because too many were open in total or from one private address.", "Look in the firewall log for a client that opens many connections to this port, and block it. The alert closes after 10 minutes without a closed connection."},
	"sign_in_certificate_expiry":     {"The certificate for sign-in with Microsoft expires soon or cannot be read. Sign-in stops when it expires.", "Open Settings, Sign-in. Prepare a new certificate, register it in Entra, test it and activate it."},
	cause.DestinationAddressesPending: {"Notifications are on hold for a channel because its destination address is not allowed yet.",
		"Open Settings, Notifications and add the channel's private addresses."},
	cause.NotificationChannelUnusable: {"Notifications are on hold for a channel because its destination cannot be used.", "Open Settings, Notifications. Edit the channel and save a usable destination."},
	ConditionFailed:                   {"The notification channel could not confirm delivery.", "Check the channel settings and send a test message before relying on it again."},
	"approver_disabled":               {"The approver no longer has global administrator access. The standing approval stays in force.", "Ask a global administrator to replace or revoke the grant."},
	cause.UpdateCheckFailed:           {"The daily check for a new version failed.", "Open Settings, Updates and check again. Check the server's access to GitHub if it fails again."},
	cause.UpdateFailed:                {"", nextUpdate},
	cause.UpdateForwardRetrying:       {"", nextUpdate},
	cause.UpdateHoldStuck:             {"", nextUpdate},
	cause.UpdateSignatureInvalid:      {"", "Do not install this release. Compare it with the publisher's announcement and report the finding."},
	cause.UpdateTrustUnavailable:      {"", "Do not install this release. Check the release trust keys on the server."},
}

// systemObjects names the parts of the installation that alerts are about and
// the page that shows each of them.
var systemObjects = map[string][2]string{
	"audit":            {"Audit log", "history"},
	"backup":           {"Backup", "settings/backup"},
	"console":          {"Server address", "settings/address"},
	"destinations":     {"Notification channels", "settings/notifications"},
	"http_validation":  {"HTTP-01 listener", "settings/dns"},
	"est":              {"EST listener", "settings/scep"},
	"erasures":         {"Record of deleted keys", "settings/backup"},
	"platform_updates": {"Platform updates", "settings/updates"},
	"restore":          {"Restore", "settings/backup"},
	"storage":          {"Server storage", "alerts"},
	"tenant_networks":  {"Networks of this tenant", "alerts"},
	"tls_validation":   {"TLS-ALPN-01 listener", "settings/dns"},
}

// A tenant does not have the pages for the server itself. Its messages link to
// the alert list instead and name who can act.
var (
	serverPages = []string{"settings/address", "settings/backup"}
	tenantNext  = map[string]string{
		cause.ErasureLedgerInvalid:  "Ask the server administrator to restore the latest intact copy of the record. The runbook has the steps under Certificate key erasure.",
		cause.ErasureWALUnconfirmed: "VERNIMP tries again at the next start. If the alert stays open, ask the server administrator to check for other programs reading the tenant's database.",
	}
)

// objectWord is what the text of a message calls a type of object. The plural
// stands in a subject line.
type words struct{ one, plural string }

var objectWords = map[string]words{
	"acme_profile_account": {"ACME profile", "ACME profiles"},
	"agent_release":        {"Agent release", "agent releases"},
	"approval":             {"Approval", "approvals"},
	"ca_profile":           {"Certificate authority", "certificate authorities"},
	"certificate":          {"Certificate", "certificates"},
	"connection_profile":   {"Connection", "connections"},
	"consumer":             {"Consumer", "consumers"},
	"deployment":           {"Delivery", "deliveries"},
	"discovery_ct_watch":   {"CT watch", "CT watches"},
	"discovery_scan_job":   {"Scan job", "scan jobs"},
	"dns_profile":          {"DNS provider", "DNS providers"},
	"dns_record":           {"DNS record", "DNS records"},
	"job":                  {"Job", "jobs"},
	"monitored_endpoint":   {"Monitored endpoint", "monitored endpoints"},
	"notification_channel": {"Notification channel", "notification channels"},
	"release":              {"Release", "releases"},
	"request":              {"Request", "requests"},
	"scep_profile":         {"Enrollment profile", "enrollment profiles"},
	"sign_in":              {"Sign-in", "sign-in alerts"},
	"system":               {"VERNIMP", "alerts"},
	"tenant":               {"Tenant", "tenants"},
	"worker_host":          {"Host", "hosts"},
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

// describeObject finds the name of an alert's object and the page that shows
// it. An object that is gone keeps its ID, and its link still names its page.
func describeObject(ctx context.Context, q store.Querier, o Object, detail map[string]any) (name, route string, err error) {
	read := func(query string, args ...any) (a, b string, err error) {
		err = q.QueryRowContext(ctx, query, args...).Scan(&a, &b)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return a, b, err
	}
	name = o.ID
	named := func(query string, args ...any) (string, error) {
		found, extra, err := read(query, args...)
		if found != "" {
			name = found
		}
		return extra, err
	}
	switch o.Type {
	case "certificate":
		_, err = named(`SELECT name,'' FROM certificates WHERE id=?`, o.ID)
	case "consumer":
		_, err = named(`SELECT COALESCE(removed_name,name),'' FROM consumers WHERE id=?`, o.ID)
	case "deployment":
		_, err = named(`SELECT c.name||' on '||COALESCE(u.removed_name,u.name),'' FROM deployments d JOIN certificates c ON c.id=d.certificate_id JOIN consumers u ON u.id=d.consumer_id WHERE d.id=?`, o.ID)
	case "connection_profile":
		_, err = named(`SELECT name,'' FROM connection_profiles WHERE id=?`, o.ID)
	case "approval":
		_, err = named(`SELECT COALESCE(c.name,(SELECT p.name FROM json_each(a.objects) o JOIN (SELECT 'acme_profile' AS kind,id,name FROM acmes_profiles UNION ALL SELECT 'scep_profile',id,name FROM scep_profiles) p
			ON p.id=json_extract(o.value,'$.id') AND p.kind=json_extract(o.value,'$.type') LIMIT 1),'Approval'),'' FROM approvals a LEFT JOIN certificates c ON c.id=a.certificate_id WHERE a.id=?`, o.ID)
	case "notification_channel":
		_, err = named(`SELECT name,'' FROM notification_channels WHERE id=?`, o.ID)
	case "discovery_ct_watch":
		_, err = named(`SELECT domain,'' FROM discovery_ct_watches WHERE id=?`, o.ID)
	case "monitored_endpoint":
		_, err = named(`SELECT name,'' FROM monitored_endpoints WHERE id=?`, o.ID)
	case "worker_host":
		_, err = named(`SELECT COALESCE(NULLIF(display_name,''),hostname),'' FROM worker_hosts WHERE id=?`, o.ID)
		route = "hosts/" + url.PathEscape(o.ID)
	case "job":
		_, err = named(`SELECT c.name,'' FROM jobs j LEFT JOIN deployments d ON d.id=j.subject_id
			JOIN certificates c ON c.id=COALESCE(d.certificate_id,j.subject_id) WHERE j.id=?`, o.ID)
		route = "jobs/" + url.PathEscape(o.ID)
	case "ca_profile":
		var source string
		source, err = named(`SELECT name,source FROM ca_profiles WHERE id=?`, o.ID)
		switch source {
		case store.CASourceVernimp:
			route = "settings/ca/vernimp/" + url.PathEscape(o.ID)
		default:
			route = "settings/ca?profile=" + url.QueryEscape(o.ID)
		}
	case "dns_profile":
		_, err = named(`SELECT name,'' FROM dns_profiles WHERE id=?`, o.ID)
		route = "settings/dns?profile=" + url.QueryEscape(o.ID)
	case "dns_record":
		var profile string
		profile, err = named(`SELECT name,dns_profile_id FROM dns_records WHERE id=?`, o.ID)
		route = "settings/dns?profile=" + url.QueryEscape(profile)
		if job := stringField(detail, "job"); idPattern.MatchString(job) {
			route = "jobs/" + url.PathEscape(job)
		}
	case "acme_profile_account":
		profile, _, _ := strings.Cut(o.ID, "/")
		_, err = named(`SELECT name,'' FROM acmes_profiles WHERE id=?`, profile)
		route = "settings/acme/" + url.PathEscape(profile)
	case "scep_profile":
		_, err = named(`SELECT name,'' FROM scep_profiles WHERE id=?`, o.ID)
		route = "settings/scep/" + url.PathEscape(o.ID)
	case "discovery_scan_job":
		_, err = named(`SELECT name,'' FROM discovery_scan_jobs WHERE id=?`, o.ID)
		route = "discovery/scan-jobs"
	case "tenant":
		_, err = named(`SELECT COALESCE(name,''),'' FROM tenants WHERE id=?`, o.ID)
		route = "settings/tenants"
	case "sign_in":
		name, route = "Sign-in with Microsoft", "settings/signin"
	case "release":
		// The ID is the repository and GitHub's number of the release.
		name, route = "VERNIMP release", "settings/updates"
	case "agent_release":
		version, _, _ := strings.Cut(o.ID, " ")
		name, route = "Agent "+version, "settings/updates"
	case "system":
		if known, ok := systemObjects[o.ID]; ok {
			name, route = known[0], known[1]
		}
	}
	return name, route, err
}
