package store

import (
	"slices"
	"testing"
)

func TestReadSplitSecretPlanRefusals(t *testing.T) {
	t.Parallel()
	copyPlanDB := secretPlanCopies(t)
	for _, tc := range []struct{ name, change string }{
		{"platform", `UPDATE database_role SET role='platform',preparing=1`},
		{"no-instance", `DELETE FROM instance`},
		{"missing-ca", `DELETE FROM internal_ca`},
		{"missing-probe", `DELETE FROM secrets WHERE purpose='kek-check'`},
		{"probe-owner", `UPDATE secrets SET object_id='elsewhere' WHERE purpose='kek-check'`},
		{"probe-duplicate", splitAuthorityOther + `UPDATE secrets SET object_id='kek-check',purpose='kek-check' WHERE purpose='other-purpose'`},
		{"probe-overlap", `UPDATE secrets SET object_id='kek-check' WHERE purpose='dns-credential'; UPDATE dns_profiles SET id='kek-check'`},
		{"probe-reference", `UPDATE platform_updates SET token_id=(SELECT id FROM secrets WHERE purpose='kek-check')`},
		{"pair-shared", `UPDATE dns_profiles SET credential_secret_id=(SELECT key_secret_id FROM internal_ca)`},
		{"unknown-table", `CREATE TABLE future(id TEXT)`},
		{"unknown-column", `ALTER TABLE versions ADD COLUMN future_secret_id TEXT`},
		{"unknown-fk", `ALTER TABLE versions ADD COLUMN future TEXT REFERENCES secrets(id)`},
		{"missing-reference", `ALTER TABLE versions RENAME COLUMN key_secret_id TO old`},
		{"unassigned", splitAuthorityOther},
		{"unreferenced-ldap", splitAuthorityOther + `UPDATE secrets SET object_id='ldap',purpose='ldap-bind' WHERE purpose='other-purpose'`},
		{"unreferenced-token", splitAuthorityOther + `UPDATE secrets SET purpose='platform-update-token' WHERE purpose='other-purpose'`},
		{"unreferenced-pair", splitAuthorityOther + `UPDATE secrets SET object_id='internal-ca',purpose='dns-credential' WHERE purpose='other-purpose'`},
		{"unnamed-notification", splitAuthorityOther + `UPDATE secrets SET purpose='notification_' WHERE purpose='other-purpose'`},
		{"bad-key-version", `UPDATE secrets SET key_version=4294967296 WHERE purpose='dns-credential'`},
		{"zero-version", `UPDATE secrets SET key_version=0 WHERE purpose='kek-check'`},
		{"invalid-id", `UPDATE secrets SET id='other' WHERE purpose='dns-credential'; UPDATE dns_profiles SET credential_secret_id='other'`},
		{"blank-owner", `UPDATE secrets SET object_id='' WHERE purpose='dns-credential'; UPDATE dns_profiles SET id=''`},
		{"invalid-time", `UPDATE secrets SET created_ms=2.2 WHERE purpose='certificate-key'`},
		{"dangling", `DELETE FROM secrets WHERE purpose='dns-credential'`},
		{"blob-reference", `UPDATE dns_profiles SET credential_secret_id=CAST(credential_secret_id AS BLOB)`},
		{"wrong-owner", `UPDATE secrets SET object_id='different' WHERE purpose='dns-credential'`},
		{"wrong-purpose", `UPDATE secrets SET purpose='device-token' WHERE purpose='dns-credential'`},
		{"two-profiles", `INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms)
			SELECT 'dns2','Other',provider,credential_secret_id,environment,created_ms FROM dns_profiles`},
		{"account-eab-swap", `UPDATE ca_profiles SET account_key_secret_id=eab_hmac_secret_id,eab_hmac_secret_id=account_key_secret_id WHERE id='ca'`},
		{"wrong-eab-owner", `UPDATE secrets SET object_id='ap' WHERE purpose='acme-server-eab'`},
		{"wrong-ca-source", `UPDATE ca_profiles SET source='manual' WHERE id='ca'`},
		{"wrong-cert", `UPDATE acme_orders SET certificate_id='other'`},
		{"second-key-for-order", splitAuthorityOther + `UPDATE secrets SET purpose='certificate-key',object_id='order' WHERE purpose='other-purpose';
			UPDATE acme_orders SET key_secret_id='sec_cccccccccccccccccccccccc'`},
		{"job-mismatch", `UPDATE secrets SET object_id='adcs' WHERE object_id='job'`},
		{"job-kind", `UPDATE jobs SET kind='inspect_host' WHERE id='job'`},
		{"job-subject", `UPDATE jobs SET subject_type='worker_host' WHERE id='job'`},
		{"wrong-issuer-source", `UPDATE ca_profiles SET source='manual' WHERE id='root'`},
		{"wrong-draft-kind", `UPDATE issuing_ca_profiles SET kind='subordinate' WHERE ca_profile_id='root'`},
		{"wrong-request-kind", `UPDATE issuing_ca_profiles SET kind='root' WHERE ca_profile_id='sub'`},
		{"manual-version", `UPDATE manual_certificate_requests SET version_id='ver'`},
		{"manual-object", `UPDATE secrets SET object_id='other' WHERE object_id='manual'`},
		{"wrong-generation", `UPDATE issuing_ca_versions SET key_secret_id=(SELECT key_secret_id FROM issuing_ca_root_drafts)`},
		{"wrong-crl-owner", `UPDATE issuing_ca_crl_failures SET ca_profile_id='sub'`},
		{"margin-without-generation", `UPDATE issuing_ca_crl_restore_margin SET key_secret_id=(SELECT key_secret_id FROM issuing_ca_requests)`},
		{"wrong-generation-owner", `UPDATE issuing_ca_generations SET ca_profile_id='sub' WHERE id='g1'`},
		{"device-scheme", `UPDATE secrets SET purpose='supplied_secret' WHERE purpose='device-token'`},
		{"fixed-unknown", `UPDATE connection_profiles SET connection_config='{"credential_kind":"unknown"}' WHERE id='fixed'`},
		{"fixed-duplicate", `UPDATE connection_profiles SET connection_config='{"credential_kind":"supplied_secret","credential_kind":"other"}' WHERE id='fixed'`},
		{"fixed-mismatch", `UPDATE connection_profiles SET connection_config='{"credential_kind":"certificate_assertion"}' WHERE id='fixed'`},
		{"pending-reused", `UPDATE pending_connection_certificates SET secret_id=(SELECT auth_secret_id FROM connection_profiles WHERE id='assert');
			DELETE FROM secrets WHERE id='sec_000000000000000000000007'`},
		{"wrong-ct-provider", `UPDATE discovery_sources SET settings='{}' WHERE id='ct'`},
		{"wrong-ct-owner", `UPDATE secrets SET object_id='other' WHERE object_id='ct'`},
		{"operation-not-host", `UPDATE secrets SET object_id='host' WHERE purpose='worker-pfx-password'`},
		{"wrong-linux-owner", `UPDATE secrets SET object_id='conn' WHERE purpose='linux-pkcs12-password'`},
		{"missing-linux-scope", `UPDATE worker_hosts SET linux_scope=''`},
		{"wrong-place", `UPDATE bindings SET kind='other'`},
		{"wrong-binding-connection", `UPDATE bindings SET connection_profile_id='device'`},
		{"unknown-binding-ref", `UPDATE bindings SET params='{"password_secret_id":"missing"}'`},
		{"multiple-password-refs", `UPDATE bindings SET params='{"password_secret_id":"sec_000000000000000000000015","password_secret_id":"sec_000000000000000000000015"}'`},
		{"wrong-deployment-ref", `UPDATE deployment_bindings SET params='{"password_secret_id":"sec_000000000000000000000003"}'`},
		{"operation-alias", `UPDATE worker_operations SET operation='{"binding":{"kind":"pkcs12_unit","params":{"password_secret_id":"sec_000000000000000000000016"}}}'`},
		{"inspect-shared-authority", `UPDATE jobs SET params=replace(params,'sec_000000000000000000000015','sec_aaaaaaaaaaaaaaaaaaaaaaaa') WHERE id='inspect'`},
		{"inspect-wrong-host", `UPDATE jobs SET subject_id='no-host' WHERE id='inspect'`},
		{"inspect-single", `UPDATE jobs SET params=(SELECT params FROM jobs WHERE id='pre') WHERE id='inspect'`},
		{"preflight-array", `UPDATE jobs SET params=(SELECT params FROM jobs WHERE id='inspect') WHERE id='pre'`},
		{"inspect-wrong-shape", `UPDATE jobs SET params=json_object('connection','conn','bindings',
			(SELECT json_extract(params,'$.binding') FROM jobs WHERE id='pre')) WHERE id='inspect'`},
		{"operation-no-binding", `UPDATE worker_operations SET operation=json_extract(operation,'$.bindings[0]')`},
		{"operation-nested", `UPDATE worker_operations SET operation=json_object('bindings',json_array(json_object('extra',json_extract(operation,'$.bindings'))))`},
		{"operation-ambiguous-kind", `UPDATE worker_operations SET operation=replace(operation,'"kind":','"Kind":"other","kind":')`},
		{"preflight-wrong-connection", `UPDATE jobs SET params=json_set(params,'$.connection','device') WHERE id='pre'`},
		{"malformed-binding", `UPDATE jobs SET params=json_object('bindings','[') WHERE id='inspect'`},
		{"unsupported-notification", `INSERT INTO notification_channels(id,name,kind,settings) VALUES('c','Fixture','fixture','{}');
			INSERT INTO notification_secrets VALUES('c','url','sec_000000000000000000000003')`},
		{"unsupported-heartbeat", `UPDATE heartbeat_settings SET url_secret_id='sec_000000000000000000000003'`},
		{"unsupported-update", `UPDATE platform_updates SET token_id='sec_000000000000000000000003'`},
		{"unsupported-flow", `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,credential_id,created_ms,expires_ms)
			VALUES('flow',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending','sec_000000000000000000000003',1,2)`},
		{"unsupported-settings", `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,pending_secret_id)
			VALUES(1,1,'','','all',1,'sec_000000000000000000000003')`},
		{"unsupported-ldap", `INSERT INTO ldap_sign_in(id,version,config,bind_secret_id,session_minutes) VALUES(1,1,'{}','sec_000000000000000000000003',5)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := copyPlanDB(t)
			migrationFixtures(t, db, tc.change)
			if plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, db)); plan != nil || err != ErrConflict {
				t.Fatal("accepted unsupported binding or returned partial plan")
			}
		})
	}
}

// A stored credential without any use stays with the tenant. Deleting it here
// would be a change to the tenant's data that nobody asked for.
func TestReadSplitSecretPlanUnreferenced(t *testing.T) {
	copyPlanDB := secretPlanCopies(t)
	for _, tc := range []struct{ name, change, id string }{
		{"old-dns", splitAuthorityOther + `UPDATE secrets SET object_id='dns',purpose='dns-credential' WHERE purpose='other-purpose'`, "sec_cccccccccccccccccccccccc"},
		{"notification", splitAuthorityOther + `UPDATE secrets SET purpose='notification_url' WHERE purpose='other-purpose'`, "sec_cccccccccccccccccccccccc"},
		{"linux", `UPDATE bindings SET params='{}'; UPDATE deployment_bindings SET params='{}';
			UPDATE worker_operations SET operation='{}'; UPDATE jobs SET params='{}'`, "sec_000000000000000000000015"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := copyPlanDB(t)
			migrationFixtures(t, db, tc.change)
			plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, db))
			if err != nil || plan[tc.id] != SplitSecretTenant {
				t.Fatal("unreferenced tenant credential was refused or lost")
			}
		})
	}
}

func TestUnknownSplitContent(t *testing.T) {
	db := open(t)
	migrationFixtures(t, db, splitAuthorityCA+secretPlanProbe)
	names := func() [2][]string {
		t.Helper()
		reader := splitAuthorityReader(t, db)
		defer reader.Rollback()
		tables, err := UnknownSplitTables(t.Context(), reader)
		platformOK(t, err)
		purposes, err := UnknownSplitSecrets(t.Context(), reader)
		platformOK(t, err)
		return [2][]string{tables, purposes}
	}
	if got := names(); got[0] != nil || got[1] != nil {
		t.Fatalf("known content reported: %v", got)
	}
	migrationFixtures(t, db, splitAuthorityOther+`CREATE TABLE future(x)`)
	if got := names(); !slices.Equal(got[0], []string{"future"}) || !slices.Equal(got[1], []string{"other-purpose"}) {
		t.Fatalf("unknown content: %v", got)
	}
}
