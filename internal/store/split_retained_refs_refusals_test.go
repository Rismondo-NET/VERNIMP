package store

import "testing"

func TestSplitRetainedReferencesCoverage(t *testing.T) {
	for _, ref := range splitAuthorityOtherRefs() {
		fields, ok := retainedReferenceFields(ref.table + "." + ref.column)
		class, planned := SplitTablePlan(ref.table)
		tenant := class == SplitKeepTenant || class == SplitHeartbeat || class == SplitNotifications
		if !ok || !planned || (fields != "") != tenant {
			t.Fatalf("unclassified consumer projection %s.%s", ref.table, ref.column)
		}
	}
	if _, ok := retainedReferenceFields("versions.future_secret_id"); ok {
		t.Fatal("unknown consumer projection")
	}
}

func TestSplitRetainedReferencesTenantRefusals(t *testing.T) {
	t.Parallel()
	db := retainedTenantDB(t)
	ctx := t.Context()
	want := retainedDigest(t, splitAuthorityReader(t, db))
	for _, tc := range []struct{ name, change string }{
		{"wrong-role", `UPDATE database_role SET role='platform',tenant_id=NULL,platform_instance_id=NULL`},
		{"missing-role", `DELETE FROM database_role`},
		{"same-instance", `UPDATE instance SET instance_id=(SELECT platform_instance_id FROM database_role)`},
		{"unlinked", `UPDATE database_role SET tenant_id='fixture'`},
		{"missing-instance", `DELETE FROM instance`},
		{"authority", splitAuthorityConsole},
		{"platform-seed", `INSERT INTO agent_console_address(singleton) VALUES(1)`},
		{"cached-response", projectAnswer},
		{"wrong-version", `UPDATE secrets SET key_version=2 WHERE purpose='kek-check'`},
		{"missing-probe", `DELETE FROM secrets WHERE purpose='kek-check'`},
		{"duplicate-probe", splitAuthorityOther + `UPDATE secrets SET purpose='kek-check',object_id='kek-check' WHERE purpose='other-purpose'`},
		{"probe-alias", `UPDATE dns_profiles SET credential_secret_id=(SELECT id FROM secrets WHERE purpose='kek-check')`},
		{"dangling", `DELETE FROM secrets WHERE purpose='dns-credential'`},
		{"wrong-owner", `UPDATE secrets SET object_id='elsewhere' WHERE purpose='dns-credential'`},
		{"wrong-purpose", `UPDATE secrets SET purpose='certificate-key' WHERE purpose='acme-account-key'`},
		{"orphan", splitAuthorityOther},
		{"wrong-certificate", `UPDATE acme_orders SET certificate_id='other'`},
		{"wrong-generation", `UPDATE issuing_ca_versions SET key_secret_id=(SELECT key_secret_id FROM issuing_ca_root_drafts)`},
		{"dangling-adcs-subject", `UPDATE jobs SET subject_id='absent' WHERE id='job'`},
		{"dangling-profile", `PRAGMA defer_foreign_keys=ON; UPDATE acmes_eab SET profile_id='missing'`},
		{"unsupported", `UPDATE heartbeat_settings SET url_secret_id=(SELECT id FROM secrets WHERE purpose='dns-credential')`},
		{"new-table", `CREATE TABLE future(x)`},
		{"new-column", `ALTER TABLE versions ADD COLUMN future_secret_id TEXT`},
		{"new-fk", `ALTER TABLE versions ADD COLUMN future TEXT REFERENCES secrets(id)`},
		{"absent-column", `ALTER TABLE versions RENAME COLUMN key_secret_id TO future`},
		{"malformed", `UPDATE jobs SET params=json_object('bindings','[') WHERE id='inspect'`},
		{"alias", `UPDATE bindings SET params=replace(params,'password_secret_id','Password_Secret_ID')`},
		{"unknown-slot", `UPDATE bindings SET params=replace(params,'password_secret_id','another_secret_id')`},
		{"unknown-layout", `UPDATE worker_operations SET operation=json_extract(operation,'$.bindings[0]')`},
		{"encoded-array-element", `UPDATE worker_operations SET operation=json_object('bindings',json_array(printf('%s',json_extract(operation,'$.bindings[0]'))))`},
		{"encoded-params", `UPDATE worker_operations SET operation=json_set(operation,'$.bindings[0].params',printf('%s',json_extract(operation,'$.bindings[0].params')))`},
		{"encoded-map", `UPDATE bindings SET params=json_quote(params)`},
		{"non-map-job", `UPDATE jobs SET params='[]' WHERE id='inspect'`},
		{"unknown-operation", `UPDATE worker_operations SET operation=json_set(operation,'$.kind','unknown')`},
		{"duplicate", `UPDATE bindings SET params=json_object('password_secret_id',json_extract(params,'$.password_secret_id'),
			'password_secret_id',json_extract(params,'$.password_secret_id'))`},
		{"duplicate-outer", `UPDATE jobs SET params=json_object('connection','conn','connection','conn','binding',json_extract(params,'$.binding')) WHERE id='pre'`},
		{"wrong-job-layout", `UPDATE jobs SET params=(SELECT params FROM jobs WHERE id='pre') WHERE id='inspect'`},
		{"wrong-kind", `UPDATE deployment_bindings SET kind='unknown'`},
		{"ambiguous-snapshot", `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state)
			SELECT deployment_id,'different',binding_id,kind,params,state FROM deployment_bindings`},
		{"missing-binding-id", `UPDATE deployment_bindings SET binding_id=''`},
		{"missing-host", `UPDATE jobs SET subject_id='missing' WHERE id='inspect'`},
		{"wrong-connection", `UPDATE jobs SET params=json_set(params,'$.connection','device') WHERE id='pre'`},
		{"wrong-operation-owner", `UPDATE secrets SET object_id='op' WHERE purpose='linux-pkcs12-password'`},
		{"operation-host-disagrees", `UPDATE deployment_bindings SET params='{}';
			INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms)
			VALUES('second','Second','fixture','device','staging',1); UPDATE deployments SET consumer_id='second'`},
		{"no-scope", `UPDATE worker_hosts SET linux_scope=''`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(ctx, tc.change)
			platformOK(t, err)
			before := transientChanges(t, tx)
			refuseRetained(t, ctx, tx)
			if transientChanges(t, tx) != before {
				t.Fatal("failure changed writer state")
			}
			platformOK(t, tx.Rollback())
		})
	}
	if retainedDigest(t, splitAuthorityReader(t, db)) != want {
		t.Fatal("rollback did not restore reference graph")
	}
}

func TestSplitRetainedReferencesMainOnly(t *testing.T) {
	db := retainedTenantDB(t)
	ctx := t.Context()
	want := retainedDigest(t, splitAuthorityReader(t, db))
	tx := inventoryTx(t, db.SQL())
	_, err := tx.ExecContext(ctx, `CREATE TEMP TABLE secrets AS SELECT * FROM main.secrets;
		CREATE TEMP TABLE database_role(role); CREATE TEMP TABLE bindings(x);
		ATTACH DATABASE ':memory:' AS other; CREATE TABLE other.jobs(id);
		PRAGMA reverse_unordered_selects=ON;`)
	platformOK(t, err)
	if retainedDigest(t, tx) != want {
		t.Fatal("shadow or unordered selection changed the commitment")
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM main.secrets WHERE purpose='kek-check'`)
	platformOK(t, err)
	refuseRetained(t, ctx, tx)
}

func TestSplitRetainedReferencesCombinedRefusals(t *testing.T) {
	copyPlanDB := secretPlanCopies(t)
	for _, tc := range []struct{ name, change string }{
		{"one-pair", `DELETE FROM console_certificate; DELETE FROM secrets WHERE purpose='console-key'`},
		{"pair-alias", `UPDATE dns_profiles SET credential_secret_id=(SELECT key_secret_id FROM internal_ca)`},
		{"embedded-pair", `UPDATE jobs SET params=replace(params,'sec_000000000000000000000015','sec_aaaaaaaaaaaaaaaaaaaaaaaa') WHERE id='inspect'`},
		{"embedded-probe", `UPDATE bindings SET params=json_object('password_secret_id',(SELECT id FROM secrets WHERE purpose='kek-check'))`},
		{"orphan", splitAuthorityOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := copyPlanDB(t)
			migrationFixtures(t, db, tc.change)
			refuseRetained(t, t.Context(), splitAuthorityReader(t, db))
		})
	}
}
