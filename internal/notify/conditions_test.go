package notify

import (
	"bytes"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// alertCase is one kind of alert: the object it is raised on and its condition.
type alertCase struct{ kind, id, condition string }

// evidence is what the alert itself says of its object, if no row names it.
func (c alertCase) evidence() map[string]any {
	if c.kind == "found_certificate" {
		return map[string]any{"certificateName": "wiki.example.test", "sighting": "sight_1"}
	}
	return map[string]any{}
}

// raisedAlerts names what each place in the source raises. A new place, or a
// changed one, fails TestEveryRaisedAlertIsExplained until it is listed here
// and conditions.go gives it a text, a name and a link.
var raisedAlerts = map[string][]alertCase{
	`acme/issuer.go | "job" | approvalMissing`:                                 {{"job", "issue-a", cause.ApprovalMissing}},
	`acme/issuer.go | objectType | store.StatusCredentialRejected`:             {{"ca_profile", "ca", cause.CredentialRejected}, {"dns_profile", "dns", cause.CredentialRejected}},
	`acme/profile_failure.go | RaiseIssuanceFailure`:                           {{"certificate", "a", cause.IssuanceFailed}},
	`acmeserver/maintenance.go | validationAlertObject | grantExpiryCondition`: {{"acme_profile_account", "enroll/account-1", "acme_grant_expiring"}},
	`acmeserver/validation.go | validationAlertObject | validationCondition`:   {{"acme_profile_account", "enroll/account-1", "acme_validation_failed"}},
	`adcs/issuer.go | "certificate" | condition`: {{"certificate", "a", cause.ADCSCAError}, {"certificate", "a", cause.ADCSIssuedOutOfBand},
		{"certificate", "a", cause.ADCSRevoked}, {"certificate", "a", cause.ADCSInvalidCertificate}, {"certificate", "a", cause.ADCSProfileChanged}},
	`adcs/issuer.go | RaiseIssuanceFailure`:                                                    {{"certificate", "a", cause.IssuanceFailed}},
	`app/anchor.go | "system" | ConditionAuditChain`:                                           {{"system", "audit", "audit_chain"}},
	`app/anchor.go | "tenant" | ConditionTenantAuditChain`:                                     {{"tenant", "tenant-1", "tenant_audit_chain"}},
	`app/contain.go | "system" | engine.ConditionPassPanicked`:                                 {{"system", "task:cleanup", "pass_panicked"}},
	`engine/engine.go | "job" | ConditionPassPanicked`:                                         {{"job", "issue-a", "pass_panicked"}},
	`app/disk_space.go | "system" | cause.DiskSpace`:                                           {{"system", "storage", cause.DiskSpace}},
	`app/cells.go | "tenant" | cellUnavailable`:                                                {{"tenant", "tenant-1", "tenant_unavailable"}},
	`app/tenant_delete.go | "tenant" | cause.TenantFilesRemain`:                                {{"tenant", "tenant-1", cause.TenantFilesRemain}},
	`app/tenant_runtime.go | "tenant" | cellUnavailable`:                                       {{"tenant", "tenant-1", "tenant_unavailable"}},
	`app/tenant_admission.go | "tenant" | cellUnavailable`:                                     {{"tenant", "tenant-1", "tenant_unavailable"}},
	`app/cells.go | kind | condition`:                                                          {{"tenant", "tenant-1", "device_claimed_by_other_tenant"}},
	`app/console.go | "system" | ConditionConsoleCertificate`:                                  {{"system", "console", "console_certificate"}},
	`app/consolehost.go | "system" | ConditionConsoleNames`:                                    {{"system", "console", "console_names"}},
	`lifecycle/revoked_in_use.go | "certificate" | cause.RevokedInUse`:                         {{"certificate", "a", cause.RevokedInUse}},
	`lifecycle/leaked_key.go | "certificate" | cause.LeakedKey`:                                {{"certificate", "a", cause.LeakedKey}},
	`lifecycle/redelivery.go | "consumer" | condition`:                                         {{"consumer", "target", "deploy_failed:b"}},
	`lifecycle/namecheck.go | "certificate" | cause.NameUnreachable`:                           {{"certificate", "a", cause.NameUnreachable}},
	`app/listener_names.go | "system" | ConditionListenerNames`:                                {{"system", "listener_names", "listener_names_waiting"}},
	`app/shared_console.go | "system" | ConditionConsolePlaces`:                                {{"system", "console_places", "console_certificate_places"}},
	`app/validation_listener.go | "system" | ConditionValidationListener`:                      {{"system", "http_validation", "validation_listener_closed"}, {"system", "tls_validation", "validation_listener_closed"}},
	`serversettings/service.go | "system" | ConditionNotApplied`:                               {{"system", "server_settings", "server_settings_not_applied"}},
	`app/est_listener.go | "system" | ConditionESTListener`:                                    {{"system", "est", "est_listener_closed"}},
	`app/validation_listener.go | "system" | ConditionListenerFull`:                            {{"system", "est", "listener_full"}, {"system", "http_validation", "listener_full"}, {"system", "tls_validation", "listener_full"}},
	`app/tenant_restore.go | "tenant" | ConditionTenantAuditChain`:                             {{"tenant", "tenant-1", "tenant_audit_chain"}},
	`approval/approver.go | "approval" | ConditionApproverDisabled`:                            {{"approval", "grant", "approver_disabled"}},
	`authn/federation.go | signInObjectType | certificateAlert`:                                {{"sign_in", "sign-in", "sign_in_certificate_expiry"}},
	`backup/restore.go | "connection_profile" | ConditionNotContacted`:                         {{"connection_profile", "p", cause.NotContactedSinceRestore}},
	`backup/restore.go | "system" | ConditionRestored`:                                         {{"system", "restore", cause.Restored}},
	`backup/restore.go | "tenant" | "tenant_unavailable"`:                                      {{"tenant", "tenant-1", "tenant_unavailable"}},
	`backup/restore.go | erasure.AlertObjectType | ConditionErasuresUnknown`:                   {{"system", "erasures", cause.ErasuresAfterBackupUnknown}},
	`backup/restore_workers.go | "worker_host" | cause.HostSuspended`:                          {{"worker_host", "host-1", cause.HostSuspended}},
	`backup/installation_set.go | "system" | alert`:                                            {{"system", "backup", cause.BackupRetention + ":0123456789abcdef"}},
	`backup/retention_alert.go | "system" | condition`:                                         {{"system", "backup", cause.BackupRetention + ":0123456789abcdef"}},
	`backup/set.go | "system" | abandonedCondition`:                                            {{"system", "backup", "backup_set_abandoned"}},
	`backup/set.go | "system" | incompleteCondition`:                                           {{"system", "backup", "backup_set_incomplete"}},
	`backup/status.go | "system" | ConditionStale`:                                             {{"system", "backup", cause.BackupStale}},
	`deploy/atomic_recovery.go | "job" | why.Code`:                                             {{"job", "issue-a", cause.PriorAtomicUploadUnresolved}},
	`deploy/deploy.go | "connection_profile" | ConditionDeviceIdentity`:                        {{"connection_profile", "p", "device_identity"}},
	`deploy/deploy.go | "connection_profile" | store.StatusCredentialRejected`:                 {{"connection_profile", "p", cause.CredentialRejected}},
	`deploy/deploy.go | "consumer" | ConditionFailed + dep.CertificateID`:                      {{"consumer", "target", "deploy_failed:b"}},
	`deploy/deploy.go | "consumer" | condition`:                                                {{"consumer", "target", "not_serving:b"}, {"consumer", "target", "chain_problem:b"}, {"consumer", "target", "name_mismatch:b"}},
	`deploy/fixed.go | "connection_profile" | fixedCredentialAttention`:                        {{"connection_profile", "p", cause.CertificateRegistrationUnconfirmed}},
	`deploy/probe.go | "consumer" | condition`:                                                 {{"consumer", "target", "not_serving:b"}, {"consumer", "target", "chain_problem:b"}, {"consumer", "target", "name_mismatch:b"}},
	`deploy/supersession.go | "consumer" | ConditionFailed + current.certificate`:              {{"consumer", "target", "deploy_failed:b"}},
	`deploy/supersession.go | "consumer" | condition`:                                          {{"consumer", "target", "deploy_failed:b"}},
	`discovery/ct_poll.go | ctWatchType | cause.DiscoveryCTExternal`:                           {{"discovery_ct_watch", "watch", cause.DiscoveryCTExternal}},
	`discovery/ct_poll.go | ctWatchType | cause.DiscoveryCTPollFailed`:                         {{"discovery_ct_watch", "watch", cause.DiscoveryCTPollFailed}},
	`discovery/ssh_jobs.go | sshObject | sshChanged`:                                           {{"discovery_ssh_host", "ssh", "ssh_host_key_changed"}},
	`discovery/ssh_jobs.go | sshObject | sshFailed`:                                            {{"discovery_ssh_host", "ssh", "ssh_check_failed"}},
	`discovery/scan.go | scanObject | cause.DiscoveryScanFailed`:                               {{"discovery_scan_job", "scan", cause.DiscoveryScanFailed}},
	`erasure/erasure.go | AlertObjectType | ConditionInvalid`:                                  {{"system", "erasures", cause.ErasureLedgerInvalid}},
	`erasure/erasure.go | AlertObjectType | ConditionWALUnconfirmed`:                           {{"system", "erasures", cause.ErasureWALUnconfirmed}},
	`issuingca/crl.go | "ca_profile" | cause.CRLPublicationFailed`:                             {{"ca_profile", "issuing", cause.CRLPublicationFailed}},
	`issuingca/crl_quarantine.go | "ca_profile" | cause.CRLRestoreHold`:                        {{"ca_profile", "issuing", cause.CRLRestoreHold}},
	`issuingca/expiry.go | "ca_profile" | cause.IssuingCAExpiring`:                             {{"ca_profile", "issuing", cause.IssuingCAExpiring}},
	`issuingca/expiry.go | "ca_profile" | cause.IssuingCAExpiryCheckFailed`:                    {{"ca_profile", "issuing", cause.IssuingCAExpiryCheckFailed}},
	`issuingca/expiry.go | "certificate" | cause.IssuingCARetired`:                             {{"certificate", "a", cause.IssuingCARetired}},
	`issuingca/issuer.go | RaiseIssuanceFailure`:                                               {{"certificate", "a", cause.IssuanceFailed}},
	`lifecycle/adcs_crl.go | "ca_profile" | listUnknown`:                                       {{"ca_profile", "ca", cause.ADCSListUnknown}},
	`lifecycle/adcs_crl.go | "ca_profile" | cause.ADCSListInUse`:                               {{"ca_profile", "ca", cause.ADCSListInUse}},
	`lifecycle/actions.go | "ca_profile" | causes.IssuingCATrustChanged`:                       {{"ca_profile", "issuing", cause.IssuingCATrustChanged}},
	`lifecycle/actions.go | "certificate" | known`:                                             {{"certificate", "a", cause.ADCSCAError}},
	`lifecycle/actions.go | RefreshIssuanceFailure`:                                            {{"certificate", "a", cause.IssuanceFailed}},
	`lifecycle/actions.go | "consumer" | causes.HostInspectOnly`:                               {{"consumer", "target", cause.HostInspectOnly}},
	`lifecycle/actions.go | "consumer" | why.Code`:                                             {{"consumer", "target", cause.PriorAtomicUploadUnresolved}},
	`lifecycle/approval_parking.go | kind | condition`:                                         {{"certificate", "a", ApprovalDue}, {"certificate", "a", cause.ApprovalMissing}, {"consumer", "target", cause.ApprovalMissing}},
	`lifecycle/customer_reports.go | notify.CustomerReport | condition + x.Period`:             {{"customer_report", "report", "report_held:2026-11"}, {"customer_report", "report", "report_not_sent:2026-11"}},
	`notify/report.go | CustomerReport | ConditionReportNotSent + ref.Period`:                  {{"customer_report", "report", "report_not_sent:2026-11"}},
	`lifecycle/ca_reissue.go | typ | cause.CAReissueWaits`:                                     {{"ca_profile", "ca", cause.CAReissueWaits}, {"ca_reissue", "replacement", cause.CAReissueWaits}},
	`lifecycle/system_setup_alerts.go | "system_setup" | causes.SetupWaits`:                    {{"system_setup", "setup", cause.SetupWaits}},
	`lifecycle/clock.go | "ca_profile" | ConditionClockOffset`:                                 {{"ca_profile", "ca", cause.ClockOffset}},
	`lifecycle/connection_certificate.go | "connection_profile" | connectionCertificateExpiry`: {{"connection_profile", "p", "connection_certificate_expiry"}},
	`lifecycle/delivery_retire.go | "consumer" | condition`:                                    {{"consumer", "target", "deploy_failed:b"}},
	`lifecycle/local_expiry.go | "certificate" | ConditionExpiring`:                            {{"certificate", "a", "expiring"}},
	`lifecycle/local_expiry.go | "consumer" | key.condition`: {{"consumer", "target", "live_stale:bind"}, {"consumer", "target", "live_expiring:bind"},
		{"consumer", "target", "delivery_window_expiry:bind"}, {"consumer", "target", "delivery_window_invalid"}},
	`lifecycle/host_certificates.go | "worker_host" | k.condition`:             {{"worker_host", "host-1", "unmanaged_expiring:" + strings.Repeat("a", 64)}, {"worker_host", "host-1", cause.RenewalUnseen}},
	`lifecycle/found_certificates.go | foundCertificate | cause.FoundExpiring`: {{"found_certificate", strings.Repeat("a", 64), cause.FoundExpiring}},
	`lifecycle/managed_probe.go | "consumer" | condition`:                      {{"consumer", "target", "live_expiring:bind"}},
	`lifecycle/renewal.go | "certificate" | conditionClockSkew`:                {{"certificate", "a", "clock_skew"}},
	`lifecycle/renewal.go | "certificate" | conditionRenewalNotExtended`:       {{"certificate", "a", "renewal_not_extended"}},
	`lifecycle/renewal.go | "certificate" | conditionRenewalTooSoon`:           {{"certificate", "a", "renewal_too_soon"}},
	`lifecycle/tenant_networks.go | "system" | cause.TenantNetworkMissing`:     {{"system", "tenant_networks", cause.TenantNetworkMissing}},
	`lifecycle/scheduler_alerts.go | "certificate" | ConditionExpiring`:        {{"certificate", "a", "expiring"}},
	`monitor/manual.go | "certificate" | cause.ManualCSRReady`:                 {{"certificate", "a", cause.ManualCSRReady}},
	`monitor/probe.go | ObjectType | condition`:                                {{"monitored_endpoint", "endpoint", cause.DeviceUnreachable}, {"monitored_endpoint", "endpoint", cause.MonitorAddressRefused}, {"monitored_endpoint", "endpoint", cause.DiscoveryScanRefused}},
	`monitor/probe.go | ObjectType | cause.DiscoveryExpired`:                   {{"monitored_endpoint", "endpoint", cause.DiscoveryExpired}},
	`monitor/probe.go | ObjectType | code`: {{"monitored_endpoint", "endpoint", cause.DiscoveryExpired}, {"monitored_endpoint", "endpoint", cause.DiscoveryExpiring},
		{"monitored_endpoint", "endpoint", cause.DiscoveryWeakKey}, {"monitored_endpoint", "endpoint", cause.DiscoveryWeakSignature}, {"monitored_endpoint", "endpoint", cause.DiscoveryNameMismatch},
		{"monitored_endpoint", "endpoint", cause.DiscoveryChainIncomplete}, {"monitored_endpoint", "endpoint", cause.DiscoveryChainUntrusted}, {"monitored_endpoint", "endpoint", cause.DiscoverySelfSigned},
		{"monitored_endpoint", "endpoint", cause.DeviceUnreachable}, {"monitored_endpoint", "endpoint", cause.MonitorAddressRefused}, {"monitored_endpoint", "endpoint", cause.EndpointNotObservable}, {"monitored_endpoint", "endpoint", cause.MonitorFingerprintAlternating}},
	`notify/outbox.go | "notification_channel" | ConditionFailed`:                          {{"notification_channel", "relay", ConditionFailed}},
	`scep/deviceproof.go | "scep_profile" | proofCondition`:                                {{"scep_profile", "scep", "scep_device_proof"}},
	`scep/intune.go | "scep_profile" | intuneCondition`:                                    {{"scep_profile", "scep", "scep_intune_certificate"}},
	`scep/maintenance.go | "scep_profile" | grantCondition`:                                {{"scep_profile", "scep", "scep_grant_expiring"}},
	`scep/maintenance.go | "scep_profile" | registrationCondition`:                         {{"scep_profile", "scep", "scep_registration_certificate"}},
	`scep/order.go | "certificate" | WithheldCondition`:                                    {{"certificate", "a", "scep_acme_withheld"}},
	`scep/stop.go | "scep_profile" | stopCondition`:                                        {{"scep_profile", "scep", "scep_certificate_withheld"}},
	`updates/audit.go | "release" | condition`:                                             {{"release", "example/product:4711", cause.UpdateSignatureInvalid}, {"release", "example/product:4711", cause.UpdateTrustUnavailable}},
	`updates/audit.go | "system" | UpdateFailed`:                                           {{"system", "platform_updates", cause.UpdateFailed}},
	`updates/audit.go | "system" | c.condition`:                                            {{"system", "platform_updates", cause.UpdateForwardRetrying}, {"system", "platform_updates", cause.UpdateHoldStuck}},
	`updates/service.go | "system" | CheckFailed`:                                          {{"system", "platform_updates", cause.UpdateCheckFailed}},
	`workerchan/agent_update_retry.go | "worker_host" | cause.AgentUpdateRetriesExhausted`: {{"worker_host", "host-1", cause.AgentUpdateRetriesExhausted}},
	`workerchan/dns_operations.go | "dns_record" | condition`:                              {{"dns_record", "record", "windows_dns_cleanup_failed"}},
	`workerchan/linux.go | "worker_host" | LinuxReceiptQuarantined`:                        {{"worker_host", "host-1", "linux_receipt_quarantined"}},
	`workerchan/operations.go | "worker_host" | LeaseCondition`:                            {{"worker_host", "host-1", "worker_lease_unknown"}},
	`workerchan/operations.go | "worker_host" | want`:                                      {{"worker_host", "host-1", cause.HostIdentityExpiring}, {"worker_host", "host-1", cause.HostIdentityExpired}},
	`workerchan/outdated.go | "worker_host" | why.Code`:                                    {{"worker_host", "host-1", cause.HostIdentityCopied}, {"worker_host", "host-1", cause.HostIdentityReturned}},
	`workerchan/operations.go | "worker_host" | SilentCondition`:                           {{"worker_host", "host-1", "host_silent"}},
	`workerchan/production_rollout.go | key.Type | cause.AgentUpdateReleaseHalted`:         {{"agent_release", "1.4.0 sha256:0123456789abcdef", cause.AgentUpdateReleaseHalted}},
	`workerchan/trust_roots.go | inspectionSubject | TrustRootsCondition`:                  {{"worker_host", "host-1", "trusted_root_failed"}},
	`workerchan/production_slots.go | "worker_host" | cause.AgentUpdateSlotStalled`:        {{"worker_host", "host-1", cause.AgentUpdateSlotStalled}},
}

// alertLinks is the page of each object type. An object needs its own page,
// or the page on which its state is shown.
var alertLinks = map[string]string{
	"acme_profile_account": "settings/acme/enroll", "agent_release": "settings/updates", "approval": "approvals", "ca_profile": "settings/ca?profile=ca", "ca_profile issuing": "settings/ca/vernimp/issuing", "ca_reissue": "certificates/replace/replacement",
	"certificate": "certificates/a", "connection_profile": "consumers/connections/p", "consumer": "consumers/target", "customer_report": "reports/report/2026-11", "discovery_ct_watch": "discovery/ct-watches/watch",
	"discovery_ssh_host": "discovery/ssh-hosts/ssh",
	"discovery_scan_job": "discovery/scan-jobs", "dns_profile": "settings/dns?profile=dns", "dns_record": "settings/dns?profile=dns", "found_certificate": "discovery/sightings/sight_1", "job": "jobs/issue-a",
	"monitored_endpoint": "discovery/monitored-endpoints/endpoint", "notification_channel": "settings/notifications", "release": "settings/updates", "scep_profile": "settings/scep/scep", "sign_in": "settings/signin", "system_setup": "secure/setup",
	"tenant": "settings/tenants", "worker_host": "hosts/host-1",
}

// issuanceFailure ends the names of the two functions of the audit writer that
// may raise a failed order. They replace or keep its facts as one unit.
const issuanceFailure = "IssuanceFailure"

// raisingCalls finds the calls that open an alert, by file and by the source
// text of the object type and the condition.
func raisingCalls(t *testing.T) []string {
	t.Helper()
	found := map[string]bool{}
	fset := token.NewFileSet()
	text := func(e ast.Expr) string {
		var b bytes.Buffer
		checkRouting(t, printer.Fprint(&b, fset, e))
		return b.String()
	}
	root := filepath.Join("..")
	checkRouting(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		if d.IsDir() {
			if rel == "audit" || rel == "store" || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if ok && strings.HasSuffix(sel.Sel.Name, issuanceFailure) {
				found[rel+" | "+sel.Sel.Name] = true
			}
			if !ok || !strings.HasPrefix(sel.Sel.Name, "RaiseAlert") {
				return true
			}
			if len(call.Args) < 6 {
				t.Errorf("%s: unexpected call of %s", rel, sel.Sel.Name)
				return true
			}
			found[rel+" | "+text(call.Args[2])+" | "+text(call.Args[4])] = true
			return true
		})
		return nil
	}))
	return slices.Sorted(maps.Keys(found))
}

// alertFixture has one object of each kind that an alert can be about.
func alertFixture(t *testing.T) *Service {
	t.Helper()
	s, _, _ := routingFixture(t)
	s.publicURL = "https://console.example.test"
	_, err := s.db.SQL().ExecContext(t.Context(), `
 INSERT INTO ca_reissues(id,key_policy,state,actor,created_ms) VALUES('replacement','','running','admin',0);
 INSERT INTO system_setups(id,author_id,connection_profile_id,plan,state,created_ms,updated_ms) VALUES('setup','requester','p','{}','open',0,0);
 INSERT INTO worker_hosts(id,hostname,display_name,address,environment,fingerprint,state,created_ms,csr) VALUES('host-1','web-01.example.test','Web 01','192.0.2.10','lab','f1','active',0,'');
 INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns','Example zone','test','','lab',0);
 INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('issue-a','issue','issue-a','certificate','a','needs_attention',0,0,0);
 INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES('order','a','issue-a','ca','failed','',0,0);
 INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms) VALUES('record','order','dns','_acme-challenge.example.test','v','created',0,0);
 INSERT INTO approvals(id,kind,certificate_id,state,created_by,created_ms,expires_ms) VALUES('grant','standing','a','active','requester',0,1);
 INSERT INTO bindings(id,certificate_id,consumer_id,connection_profile_id,kind,created_ms) VALUES('bind','b','target','p','test',0);
 INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms) VALUES('tenant-1','Example tenant',0,'active',1,1,0,0);
 INSERT INTO ca_profiles(id,name,directory_url,environment,source,created_ms) VALUES('issuing','Lab issuing CA','','lab','vernimp',0);
 INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES('ca','root','{}');
 INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('enroll','Lab enrollment','ca','lab','{}','requester');
 INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('scep','Printer enrollment','ca','lab','{}','requester',0,0);
 INSERT INTO discovery_sources(id,kind,name) VALUES('ct','ct','CT');
 INSERT INTO discovery_ct_watches(id,source_id,domain,interval_seconds,expected_issuers,paused,revision) VALUES('watch','ct','example.test',3600,'[]',0,1);
 INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES('ssh-secret','ssh','discovery-ssh-key',1,X'00',X'00',0);
 INSERT INTO discovery_ssh_hosts(id,settings,public_key,key_secret_id,revision) VALUES('ssh','{"name":"File server"}','','ssh-secret',1);
 INSERT INTO discovery_scan_jobs(id,name,settings,paused,revision) VALUES('scan','Server room','{}',0,1);
 INSERT INTO customer_reports(id,revision,customer,spec,created_ms) VALUES('report',1,'Example Customer','{}',0);
 INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('endpoint','Intranet','web.example.test',443,'tls','web.example.test',3600,'[]',0,0);`)
	checkRouting(t, err)
	return s
}

func TestStoppedAgentUpdateNamesTheVersionedAction(t *testing.T) {
	s := alertFixture(t)
	m, err := s.alert(t.Context(), s.db.SQL(), "worker_host", "host-1", cause.AgentUpdateRetriesExhausted, nil)
	checkRouting(t, err)
	if !strings.Contains(m.NextAction, "Update the agent to the version shown") {
		t.Errorf("next step names the wrong action: %q", m.NextAction)
	}
}

func TestADCSListWarning(t *testing.T) {
	s := alertFixture(t)
	m, err := s.alert(t.Context(), s.db.SQL(), "ca_profile", "ca", cause.ADCSListUnknown, nil)
	checkRouting(t, err)
	if m.Cause.Severity != "warning" {
		t.Fatalf("status unknown was sent as %q", m.Cause.Severity)
	}
}

func TestEveryRaisedAlertIsExplained(t *testing.T) {
	found := raisingCalls(t)
	for _, call := range found {
		if len(raisedAlerts[call]) == 0 {
			t.Errorf("%s opens an alert that no notification text is tested for. Add it to raisedAlerts and conditions.go.", call)
		}
	}
	for call := range raisedAlerts {
		if !slices.Contains(found, call) {
			t.Errorf("%s no longer opens an alert", call)
		}
		for _, c := range raisedAlerts[call] {
			if (c.condition == cause.IssuanceFailed) != strings.HasSuffix(call, issuanceFailure) {
				t.Errorf("%s raises %s. Only the functions of the audit writer for failed orders may do that, or the alert keeps facts of another order.", call, c.condition)
			}
		}
	}

	s := alertFixture(t)
	ctx := t.Context()
	generic := cause.Sentence(cause.Cause{Code: cause.Failed}, false)
	covered := map[string]bool{}
	for _, call := range slices.Sorted(maps.Keys(raisedAlerts)) {
		for _, c := range raisedAlerts[call] {
			code, _, _ := strings.Cut(c.condition, ":")
			covered[code] = true
			m, err := s.alert(ctx, s.db.SQL(), c.kind, c.id, c.condition, c.evidence())
			checkRouting(t, err)
			at := c.kind + "/" + c.condition
			entry, ok := explain(code, c.kind, nil)
			if !ok {
				t.Errorf("%s has no entry in explanations", at)
			}
			if m.Cause.Summary == "" || m.Cause.Summary == generic || strings.HasPrefix(m.Cause.Summary, "VERNIMP reports: ") {
				t.Errorf("%s does not say what is wrong: %q", at, m.Cause.Summary)
			}
			if entry.next == "" || m.NextAction == "" {
				t.Errorf("%s does not say what to do", at)
			}
			if entry.title == "" || m.Title != entry.title {
				t.Errorf("%s has no title", at)
			}
			if m.Object.Name == "" || m.Object.Name == c.id || !strings.HasSuffix(m.Subject, ": "+m.Object.Name) {
				t.Errorf("%s does not name its object: %q", at, m.Subject)
			}
			want := alertLinks[c.kind]
			if c.kind == "system" {
				want = systemObjects[c.id][1]
				if strings.HasPrefix(c.id, "task:") {
					want = "alerts"
				}
			}
			if own := alertLinks[c.kind+" "+c.id]; own != "" {
				want = own
			}
			if elsewhere := conditionPages[code]; elsewhere != "" && c.kind != "ca_reissue" {
				want = elsewhere
			}
			if want == "" || !strings.HasPrefix(m.URL, "https://console.example.test/#"+want) {
				t.Errorf("%s links to %q, want %q", at, m.URL, want)
			}
			if first, _, _ := strings.Cut(m.plainText(), ":"); strings.Contains(first, "_") || objectWords[c.kind].one == "" || objectWords[c.kind].plural == "" {
				t.Errorf("%s starts with an internal name: %q", at, first)
			}
		}
	}
	for key := range explanations {
		if code, _, _ := strings.Cut(key, " "); !covered[code] {
			t.Errorf("explanations holds %s, which nothing raises", key)
		}
	}
}

// Whatever closes because its object was removed leads to the alerts. The page
// of the object is gone.
func TestClosingMessageOfARemovedObjectLeadsToTheAlerts(t *testing.T) {
	s := alertFixture(t)
	ctx := t.Context()
	in := routingInput()
	in.Events, in.TeamID, in.Environment = []string{Resolved}, "", ""
	_, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	seen := map[alertCase]bool{}
	for _, cases := range raisedAlerts {
		for _, c := range cases {
			if seen[c] {
				continue
			}
			seen[c] = true
			checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), c.kind, c.id, c.condition, "excluded"))
			checkRouting(t, s.db.Tx(ctx, func(tx *sql.Tx) error {
				_, err := s.aud.CloseRemovedObject(ctx, tx, c.kind, c.id, "Old name")
				return err
			}))
			var url string
			checkRouting(t, s.db.SQL().QueryRowContext(ctx, `SELECT COALESCE(MAX(json_extract(payload,'$.url')),'no message') FROM notification_outbox`).Scan(&url))
			want := "https://console.example.test/#alerts"
			if c.kind == "notification_channel" {
				want = "no message" // a channel does not report itself
			}
			if url != want {
				t.Errorf("%s/%s leads to %q", c.kind, c.condition, url)
			}
			_, err := s.db.SQL().ExecContext(ctx, `DELETE FROM notification_outbox`)
			checkRouting(t, err)
		}
	}
}

// An object can be gone when its alert is reported, and a newer producer can
// raise a condition this table does not know.
func TestAlertOfUnknownConditionOrObjectStaysReadable(t *testing.T) {
	s, _, _ := routingFixture(t)
	m, err := s.alert(t.Context(), s.db.SQL(), "worker_host", "gone", "disk_nearly_full", map[string]any{})
	checkRouting(t, err)
	if m.Cause.Summary != "VERNIMP reports: disk nearly full." || m.NextAction == "" || m.Object.Name != "gone" || !strings.HasSuffix(m.URL, "#hosts/gone") {
		t.Fatalf("%+v %+v", m, m.Cause)
	}
	m, err = s.alert(t.Context(), s.db.SQL(), "worker_host", "gone", "host_silent", map[string]any{"lastSeen": "2026-01-01T00:00:00Z"})
	checkRouting(t, err)
	if !strings.HasSuffix(m.Cause.Summary, "Last contact: 1 January 2026, 00:00 UTC.") {
		t.Fatalf("summary: %q", m.Cause.Summary)
	}
}

// A console link keeps a query that is already part of the page's address.
func TestConsoleLinkKeepsAnExistingQuery(t *testing.T) {
	s, _, _ := routingFixture(t)
	s.linkHint = "tenant one"
	if got := s.consoleLink("settings/ca?profile=ca"); !strings.HasSuffix(got, "#settings/ca?profile=ca&linkHint=tenant+one") {
		t.Fatal(got)
	}
	if got := s.consoleLink("alerts"); !strings.HasSuffix(got, "#alerts?linkHint=tenant+one") {
		t.Fatal(got)
	}
}

// A tenant has no pages for the server itself, so its messages must not link
// there. The console leaves out the same pages (SERVER_SETTINGS in ui.js).
func TestTenantAlertLinksOpenInTheTenant(t *testing.T) {
	s, _, _ := routingFixture(t)
	s.linkHint = "tenant-one"
	source, err := os.ReadFile(filepath.Join("..", "..", "web", "static", "ui.js"))
	checkRouting(t, err)
	var console []string
	for _, page := range serverPages {
		if page == "settings/server" {
			continue // a platform administrator opens it from a tenant
		}
		console = append(console, "'"+strings.TrimPrefix(page, "settings/")+"'")
	}
	if want := "SERVER_SETTINGS = [" + strings.Join(console, ", ") + "]"; !bytes.Contains(source, []byte(want)) {
		t.Errorf("the console does not close the same pages: %s", want)
	}
	for _, cases := range raisedAlerts {
		for _, c := range cases {
			m, err := s.alert(t.Context(), s.db.SQL(), c.kind, c.id, c.condition, c.evidence())
			checkRouting(t, err)
			for _, page := range serverPages {
				if strings.Contains(m.URL, "#"+page) || strings.Contains(m.NextAction, pageNames[page]) {
					t.Errorf("%s %s sends a tenant to a page it does not have: %s %s", c.kind, c.condition, m.URL, m.NextAction)
				}
			}
			if !strings.HasSuffix(m.URL, "linkHint=tenant-one") {
				t.Errorf("%s %s links to %q", c.kind, c.condition, m.URL)
			}
			if strings.HasSuffix(m.URL, "/#alerts?linkHint=tenant-one") && tenantNext[c.condition] == "" && c.kind != "system" {
				t.Errorf("%s %s does not name who can act: %q", c.kind, c.condition, m.NextAction)
			}
		}
	}
}

// Alerts that an older version opened keep their classification, but their
// reminders and resolution use the current text.
func TestAlertOpenedByOlderVersionGetsItsText(t *testing.T) {
	s, _, _ := routingFixture(t)
	ctx := t.Context()
	old := `{"version":1,"event":"failure","subject":"Failure: ca","object":{"type":"ca_profile","id":"ca","name":"ca"},"cause":{"code":"clock_offset","severity":"error","summary":"The work failed."},"url":"/#alerts"}`
	m, err := s.storedAlert(ctx, s.db.SQL(), old, "clock_offset")
	checkRouting(t, err)
	if m.Subject != "Failure: Test" || m.Event != Failure || m.Cause.Severity != "error" || m.Cause.Summary != explanations["clock_offset"].summary || !strings.Contains(m.URL, "settings/ca?profile=ca") {
		t.Fatalf("%+v %+v", m, m.Cause)
	}
}

// The reader of a message has no console that shows a time in local words.
func TestMessageWritesTimesForPeople(t *testing.T) {
	text := Message{Object: &Object{Type: "consumer", Name: "app.example.test"}, URL: "https://console.example.test/#alerts",
		Cause: &MessageCause{Summary: "The delivery continues when the window opens at 2026-12-24T01:00:00Z, not on 2027-02-30T10:00:00Z.", Evidence: map[string]string{"expires_at": "2027-01-02T03:04:05Z"}}}.plainText()
	for _, want := range []string{"opens at 24 December 2026, 01:00 UTC, not on 2027-02-30T10:00:00Z.", "2 January 2027, 03:04 UTC"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if len(isoTime.FindAllString(text, -1)) != 1 {
		t.Errorf("a time as the API writes it is left in\n%s", text)
	}
}
