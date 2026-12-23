package store

import (
	"context"
	"database/sql"
	"maps"
	"testing"
)

func retainedDigest(t *testing.T, tx *sql.Tx) [32]byte {
	t.Helper()
	before := transientChanges(t, tx)
	got, err := SplitRetainedReferencesSHA256(t.Context(), tx)
	if err != nil || got == ([32]byte{}) || transientChanges(t, tx) != before {
		t.Fatal("missing commitment or modified transaction")
	}
	return got
}

func refuseRetained(t *testing.T, ctx context.Context, tx *sql.Tx) {
	t.Helper()
	if got, err := SplitRetainedReferencesSHA256(ctx, tx); err != ErrConflict || got != ([32]byte{}) {
		t.Fatal("accepted invalid graph or returned a partial commitment")
	}
}

const retainedLink = `UPDATE main.database_role SET role='tenant',tenant_id='` + projectTenant + `',
	platform_instance_id=(SELECT instance_id FROM main.instance);
	UPDATE main.instance SET instance_id='inst_111111111111111111111111';`

func TestSplitRetainedReferencesAcrossRoles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mixed bool
	}{{"probe", false}, {"mixed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newClearFixture(t, tc.mixed)
			want := retainedDigest(t, f.source)
			platform := splitUsersReader(t, f.staged)
			refuseRetained(t, ctx, platform)
			tx := inventoryTx(t, f.db.SQL())
			refuseRetained(t, ctx, tx)
			f.prepare(t, tx, platform)
			platformOK(t, ClearSplitPlatform(ctx, tx, f.source, platform, f.installation))
			refuseRetained(t, ctx, tx)
			_, err := tx.ExecContext(ctx, retainedLink)
			platformOK(t, err)
			if retainedDigest(t, tx) != want || retainedDigest(t, f.source) != want {
				t.Fatal("role, platform pairs or rewrap changed the reference graph")
			}
			platformOK(t, tx.Rollback())
			f.original(t)
		})
	}
}

// Standalone synthetic tenant reader, not an intermediate commit of a flip.
// As in secretPlanDB all envelopes are inert placeholders.
func retainedTenantDB(t *testing.T) *DB {
	t.Helper()
	db := secretPlanDB(t)
	migrationFixtures(t, db, `DELETE FROM internal_ca; DELETE FROM console_certificate;
		DELETE FROM secrets WHERE purpose IN ('internal-ca-key','console-key');
		DELETE FROM agent_console_address; DELETE FROM server_settings; DELETE FROM platform_updates;
		UPDATE secrets SET key_version=1; UPDATE instance SET instance_id='inst_000000000000000000000000';`+retainedLink)
	return db
}

func TestSplitRetainedReferencesIndependentReader(t *testing.T) {
	ctx := t.Context()
	db := secretPlanDB(t)
	source := splitAuthorityReader(t, db)
	want := retainedDigest(t, source)
	migrationFixtures(t, db, `UPDATE secrets SET wrapped_dek=randomblob(3),ciphertext=randomblob(4),created_ms=7;
		UPDATE internal_ca SET key_secret_id='sec_dddddddddddddddddddddddd';
		UPDATE secrets SET id='sec_dddddddddddddddddddddddd' WHERE purpose='internal-ca-key';
		UPDATE bindings SET params='{ "ignored": "fixture", "password_secret_id": "sec_000000000000000000000015" }';
		UPDATE deployment_bindings SET binding_key='pkcs12_unit?unit=fixture';
		UPDATE worker_operations SET operation=json_set(operation,'$.unrelated',1);
		UPDATE issuing_ca_crl_failures SET attempts=attempts+1;`)
	if retainedDigest(t, splitAuthorityReader(t, db)) != want {
		t.Fatal("non-binding data entered the commitment")
	}
	migrationFixtures(t, db, `UPDATE secrets SET id='sec_eeeeeeeeeeeeeeeeeeeeeeee' WHERE purpose='kek-check'`)
	if retainedDigest(t, splitAuthorityReader(t, db)) == want {
		t.Fatal("probe replacement did not change the commitment")
	}
	tenant := retainedTenantDB(t)
	reader := splitAuthorityReader(t, tenant)
	if retainedDigest(t, reader) != want {
		t.Fatal("independent tenant snapshot disagrees")
	}
	migrationFixtures(t, tenant, `UPDATE issuing_ca_versions SET generation_id='g2'`)
	if retainedDigest(t, reader) != want || retainedDigest(t, splitAuthorityReader(t, tenant)) == want {
		t.Fatal("missing snapshot isolation or undetected tenant drift")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseRetained(t, cancelled, source)
	refuseRetained(t, ctx, nil)
	platformOK(t, source.Rollback())
	refuseRetained(t, ctx, source)
}

func TestSplitRetainedReferencesDrift(t *testing.T) {
	t.Parallel()
	copyPlanDB := secretPlanCopies(t)
	const single = `UPDATE worker_operations SET operation=json_object('binding',json_extract(operation,'$.bindings[0]'))`
	for _, tc := range []struct{ name, change string }{
		{"generation-link", `UPDATE issuing_ca_versions SET generation_id='g2'`},
		{"generation-number", `UPDATE issuing_ca_generations SET generation=7 WHERE id='g2'`},
		{"margin", `DELETE FROM issuing_ca_crl_restore_margin`},
		{"failure", `DELETE FROM issuing_ca_crl_failures`},
		{"issuer", `UPDATE acmes_profiles SET ca_id='sub'`},
		{"order", `DELETE FROM acme_orders`},
		{"order-job", `UPDATE acme_orders SET job_id='other-job'`},
		{"adcs-subject", `UPDATE jobs SET subject_id='other' WHERE id='job'`},
		{"pending-current", `UPDATE connection_profiles SET auth_secret_id='sec_000000000000000000000007' WHERE id='assert';
			UPDATE pending_connection_certificates SET secret_id='sec_000000000000000000000006'`},
		{"worker-job", `UPDATE worker_operations SET job_id='inspect'`},
		{"binding", `UPDATE bindings SET params='{}'`},
		{"binding-id", `UPDATE bindings SET id='replacement'`},
		{"snapshot", `UPDATE deployment_bindings SET params='{}'`},
		{"snapshot-id", `UPDATE deployment_bindings SET binding_id='changed'`},
		{"single", single},
		{"operation-kind", `UPDATE worker_operations SET operation=json_set(operation,'$.kind','inventory')`},
		{"array", `UPDATE worker_operations SET operation='{}'`},
		{"array-index", `UPDATE worker_operations SET operation=json_object('bindings',json_array(json('{}'),json_extract(operation,'$.bindings[0]')))`},
		{"additional-use", `UPDATE worker_operations SET operation=json_insert(operation,'$.bindings[#]',json_extract(operation,'$.bindings[0]'))`},
		{"inspection", `UPDATE jobs SET params='{}' WHERE id='inspect'`},
		{"preflight", `UPDATE jobs SET params='{}' WHERE id='pre'`},
		{"preflight-kind", `UPDATE jobs SET params=replace(params,'pkcs12_file','pkcs12_unit') WHERE id='pre'`},
		{"consumer", `INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms)
			VALUES('second','Second','fixture','conn','staging',1); UPDATE deployments SET consumer_id='second'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := copyPlanDB(t)
			before := splitAuthorityReader(t, db)
			want := retainedDigest(t, before)
			plan, err := ReadSplitSecretPlan(t.Context(), before)
			platformOK(t, err)
			migrationFixtures(t, db, tc.change)
			after := splitAuthorityReader(t, db)
			other, err := ReadSplitSecretPlan(t.Context(), after)
			if err != nil || !maps.Equal(plan, other) || retainedDigest(t, after) == want {
				t.Fatal("expected identical classifications but distinct reference graphs")
			}
		})
	}
}
