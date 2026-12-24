package store

import (
	"context"
	"database/sql"
	"testing"
)

// Only inert placeholders: even the positive fixtures have no usable envelopes.
const secretPlanProbe = `INSERT INTO secrets VALUES('sec_000000000000000000000000','kek-check','kek-check',1,zeroblob(0),zeroblob(0),1);`

const secretPlanProfiles = `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,account_key_secret_id,eab_hmac_secret_id,eab_kid)
	VALUES('ca','CA','','staging',1,'sec_000000000000000000000001','sec_000000000000000000000002','fixture');
	INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms)
	VALUES('dns','DNS','fixture','sec_000000000000000000000003','staging',1);
	INSERT INTO connection_profiles(id,name,adapter,host,port,auth_secret_id,environment,created_ms,connection_config,credential_certificate_pem) VALUES
	('device','Device','fixture','fixture.invalid',443,'sec_000000000000000000000004','staging',1,'null',''),
	('fixed','Fixed','fixture','fixed',0,'sec_000000000000000000000005','staging',1,'{"credential_kind":"supplied_secret"}',''),
	('assert','Assertion','fixture','assert',0,'sec_000000000000000000000006','staging',1,'{}','fixture');
	INSERT INTO pending_connection_certificates VALUES('assert','sec_000000000000000000000007','fixture');
	INSERT INTO discovery_sources(id,kind,name,settings,ct_token_secret_id) VALUES('ct','ct_log','Fixture','{"provider":"cert_spotter"}','sec_000000000000000000000008');`

const secretPlanLeaf = `INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms)
	VALUES('crt','Fixture','[]','ca','{}','staging',1),('other','Second','[]','ca','{}','staging',2);
	INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
	VALUES('ver','crt','order','fixture','','sec_000000000000000000000009','fixture',1,3,'1',1);
	INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
	VALUES('order','crt','job','ca','valid','sec_000000000000000000000009',1,2);
	INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES('other','{}');
	INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms)
	VALUES('manual','other',zeroblob(0),'sec_000000000000000000000010',1);`

const secretPlanIssuers = `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source)
	VALUES('root','Root','','staging',1,'vernimp'),('sub','Sub','','staging',1,'vernimp');
	INSERT INTO issuing_ca_profiles VALUES('root','root','{}'),('sub','subordinate','{}');
	INSERT INTO issuing_ca_generations(id,ca_profile_id,generation,active,key_secret_id,cert_der,chain_pem,issuer_url,crl_url,not_after_ms,
		crl_der,crl_number,crl_this_update_ms,crl_next_update_ms,crl_refresh_ms) VALUES
	('g1','root',1,0,'sec_000000000000000000000011',zeroblob(0),'','','',9,zeroblob(0),1,1,2,2),
	('g2','root',2,1,'sec_000000000000000000000011',zeroblob(0),'','','',9,zeroblob(0),1,1,2,2);
	INSERT INTO issuing_ca_crl_restore_margin VALUES('sec_000000000000000000000011');
	INSERT INTO issuing_ca_crl_failures VALUES('sec_000000000000000000000011','root',1,NULL,'');
	INSERT INTO issuing_ca_versions VALUES('ver','g1','sec_000000000000000000000011','1');
	INSERT INTO issuing_ca_root_drafts VALUES('root',3,'sec_000000000000000000000012',zeroblob(0),0,'','');
	INSERT INTO issuing_ca_requests VALUES('sub',1,zeroblob(0),'sec_000000000000000000000013','','');
	INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('ap','Fixture','root','staging','{}','fixture');
	INSERT INTO acmes_eab(id,profile_id,secret_id,label,created_ms) VALUES('eab','ap','sec_000000000000000000000014','fixture',1);`

const secretPlanWorkers = `INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms)
	VALUES('conn','Worker','fixture','worker.invalid',0,'staging',1);
	INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id,linux_scope)
	VALUES('host','worker.invalid','','staging','fixture','active',1,zeroblob(0),'conn','{}');
	INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('consumer','Fixture','fixture','conn','staging',1);
	INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms)
	VALUES('binding','consumer','conn','crt','pkcs12_file','{"password_secret_id":"sec_000000000000000000000015"}',1);
	INSERT INTO deployments(id,version_id,consumer_id,certificate_id,created_ms,updated_ms) VALUES('delivery','ver','consumer','crt',1,2);
	INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state)
	VALUES('delivery','key','binding','pkcs12_unit','{"password_secret_id":"sec_000000000000000000000015"}','verified');
	INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES
	('inspect','inspect_host','inspect','worker_host','host','succeeded',json_object('connection','conn','bindings',CAST('[{"kind":"pkcs12_unit","params":{"password_secret_id":"sec_000000000000000000000015"}}]' AS TEXT)),1,1,1),
	('pre','preflight_binding','pre','worker_host','host','succeeded',json_object('connection','conn','binding',CAST('{"kind":"pkcs12_file","params":{"password_secret_id":"sec_000000000000000000000015"}}' AS TEXT)),1,1,1),
	('job','issue','job','certificate','crt','succeeded','{}',1,1,1);
	INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,password_secret_id)
	VALUES('op','call','host','job','delivery','reported','{"bindings":[{"kind":"pkcs12_unit","params":{"password_secret_id":"sec_000000000000000000000015"}}]}',1,'sec_000000000000000000000016');
	INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('adcs','ADCS','','staging',1,'adcs-agent');
	INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days)
	VALUES('adcs','host','','','[]','[]',1);
	INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms)
	VALUES('job','adcs','sec_000000000000000000000017',zeroblob(0),'issued',2,1);`

func secretPlanDB(t *testing.T) *DB {
	t.Helper()
	db := open(t)
	migrationFixtures(t, db, splitAuthorityCA+splitAuthorityConsole+secretPlanProbe)
	for i, pair := range [][2]string{
		{"ca", "acme-account-key"}, {"ca", "acme-eab-hmac-key"}, {"dns", "dns-credential"},
		{"device", "device-token"}, {"fixed", "supplied_secret"}, {"assert", "certificate_assertion"},
		{"assert", "certificate_assertion"}, {"ct", "discovery-cert-spotter-token"},
		{"order", "certificate-key"}, {"manual", "certificate-key"}, {"root", "issuing-ca-key"},
		{"root", "issuing-ca-key"}, {"sub", "issuing-ca-key"}, {"eab", "acme-server-eab"},
		{"host", "linux-pkcs12-password"}, {"op", "worker-pfx-password"}, {"job", "certificate-key"},
	} {
		_, err := db.SQL().ExecContext(t.Context(), `INSERT INTO secrets VALUES(printf('sec_%024d',?),?,?,2,zeroblob(0),zeroblob(0),1)`, i+1, pair[0], pair[1])
		platformOK(t, err)
	}
	migrationFixtures(t, db, secretPlanProfiles+secretPlanLeaf+secretPlanIssuers+secretPlanWorkers)
	return db
}

// Copy only inert synthetic rows, never a computed plan or a sealed fixture.
func secretPlanCopies(t *testing.T) func(*testing.T) *DB {
	t.Helper()
	data := takeSplitImage(t, inactiveFixture{}, secretPlanDB(t)).data
	return func(t *testing.T) *DB { return openStoreImage(t, data) }
}

func TestReadSplitSecretPlan(t *testing.T) {
	ctx := t.Context()
	db := secretPlanDB(t)
	src := splitAuthorityReader(t, db)
	plan, err := ReadSplitSecretPlan(ctx, src)
	if err != nil || len(plan) != 20 || plan["missing"] != SplitSecretUnknown ||
		plan["sec_000000000000000000000000"] != SplitSecretKEKProbe || plan["sec_aaaaaaaaaaaaaaaaaaaaaaaa"] != SplitSecretPlatformPair ||
		plan["sec_bbbbbbbbbbbbbbbbbbbbbbbb"] != SplitSecretPlatformPair {
		t.Fatal("unexpected installation projection")
	}
	for i := 1; i <= 17; i++ {
		var id string
		platformOK(t, src.QueryRowContext(ctx, `SELECT printf('sec_%024d',?)`, i).Scan(&id))
		if plan[id] != SplitSecretTenant {
			t.Fatal("missing tenant classification")
		}
	}
	migrationFixtures(t, db, splitAuthorityOther)
	if fresh, err := ReadSplitSecretPlan(ctx, splitAuthorityReader(t, db)); fresh != nil || err != ErrConflict {
		t.Fatal("accepted unknown row in new snapshot or leaked partial plan")
	}
	delete(plan, "sec_aaaaaaaaaaaaaaaaaaaaaaaa")
	if again, err := ReadSplitSecretPlan(ctx, src); err != nil || len(again) != 20 {
		t.Fatal("did not recompute original snapshot independently")
	}
}

// A reference must be sufficient on its own. In the mixed fixture an omitted
// JSON path could otherwise be masked by another use of the same ID.
func TestReadSplitSecretPlanSingleBinding(t *testing.T) {
	copyPlanDB := secretPlanCopies(t)
	const clear = `UPDATE bindings SET params='{}'; UPDATE deployment_bindings SET params='{}';
		UPDATE worker_operations SET operation='{}'; UPDATE jobs SET params='{}';`
	const params = `'{"password_secret_id":"sec_000000000000000000000015"}'`
	const binding = `json_object('kind','pkcs12_file','params',json(` + params + `))`
	for _, tc := range []struct{ name, change string }{
		{"binding", `UPDATE bindings SET params=` + params},
		{"delivery", `UPDATE deployment_bindings SET params=` + params},
		{"single-operation", `UPDATE worker_operations SET operation=json_object('binding',` + binding + `)`},
		{"array-operation", `UPDATE worker_operations SET operation=json_object('bindings',json_array(json('{}'),` + binding + `))`},
		{"inspection", `UPDATE jobs SET params=json_object('connection','conn','bindings',printf('%s',json_array(` + binding + `))) WHERE id='inspect'`},
		{"preflight", `UPDATE jobs SET params=json_object('connection','conn','binding',printf('%s',` + binding + `)) WHERE id='pre'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := copyPlanDB(t)
			migrationFixtures(t, db, clear+tc.change)
			plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, db))
			if err != nil || plan["sec_000000000000000000000015"] != SplitSecretTenant {
				t.Fatal("did not recognize isolated host reference")
			}
		})
	}
}

func TestReadSplitSecretPlanTransactions(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	migrationFixtures(t, db, splitAuthorityCA+secretPlanProbe)
	src := splitAuthorityReader(t, db)
	if plan, err := ReadSplitSecretPlan(ctx, src); err != nil || len(plan) != 2 {
		t.Fatal("refused minimal inventory without console pair")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if plan, err := ReadSplitSecretPlan(cancelled, src); plan != nil || err != ErrConflict {
		t.Fatal("accepted cancellation")
	}
	platformOK(t, src.Rollback())
	if plan, err := ReadSplitSecretPlan(ctx, src); plan != nil || err != ErrConflict {
		t.Fatal("accepted ended snapshot")
	}
	if plan, err := ReadSplitSecretPlan(ctx, inventoryTx(t, db.SQL())); plan != nil || err != ErrConflict {
		t.Fatal("accepted writable source")
	}
	if plan, err := ReadSplitSecretPlan(ctx, nil); plan != nil || err != ErrConflict {
		t.Fatal("accepted nil snapshot")
	}
}

func TestSplitSecretPlanCoverage(t *testing.T) {
	for _, ref := range splitAuthorityOtherRefs() {
		if query, ok := splitSecretReference(ref.table, ref.column); !ok || query == "" {
			t.Fatal("missing direct reference rule")
		}
	}
	if _, ok := splitSecretReference("versions", "future_secret_id"); ok {
		t.Fatal("unknown slot inherited a supported disposition")
	}
}

// Retiring a profile leaves it without a credential. That must not stop a
// conversion, while a profile in use without its credential still does.
func TestReadSplitSecretPlanRetiredProfiles(t *testing.T) {
	copyPlanDB := secretPlanCopies(t)
	db := copyPlanDB(t)
	platformOK(t, db.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := RetireDNSProfile(t.Context(), tx, "dns", "dns-credential", T(5)); err != nil {
			return err
		}
		return RetireCAProfile(t.Context(), tx, "ca", "acme-account-key", "acme-eab-hmac-key", T(5))
	}))
	plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, db))
	if err != nil || len(plan) != 17 {
		t.Fatalf("retired profiles stop the conversion: %d, %v", len(plan), err)
	}
	lost := copyPlanDB(t)
	migrationFixtures(t, lost, `UPDATE dns_profiles SET credential_secret_id=''; DELETE FROM secrets WHERE object_id='dns';`)
	if plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, lost)); plan != nil || err != ErrConflict {
		t.Fatal("a missing credential was accepted")
	}
}

// What was delivered to a Linux host with a PKCS#12 password stays in the
// history. Removing or moving the consumer, or deleting the host, is ordinary
// work and must not stop a later conversion.
func TestSplitCarriesDeliveriesOfRemovedConsumers(t *testing.T) {
	copyPlanDB := secretPlanCopies(t)
	const remove = `DELETE FROM bindings; UPDATE consumers SET removed_name=name,name='removed:'||id,paused=1,connection_profile_id=NULL;`
	for name, change := range map[string]string{
		"moved":            `UPDATE consumers SET connection_profile_id='device'; UPDATE bindings SET connection_profile_id='device',params='{}'`,
		"consumer removed": remove,
		"host deleted":     remove + `UPDATE worker_hosts SET state='revoked',connection_id=NULL,deleted_ms=5; DELETE FROM connection_profiles WHERE id='conn'`,
	} {
		t.Run(name, func(t *testing.T) {
			db := copyPlanDB(t)
			before := retainedDigest(t, splitAuthorityReader(t, db))
			migrationFixtures(t, db, change)
			plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, db))
			if err != nil || plan["sec_000000000000000000000015"] != SplitSecretTenant {
				t.Fatalf("the history stops the conversion: %v", err)
			}
			if retainedDigest(t, splitAuthorityReader(t, db)) == before {
				t.Fatal("the changed history has the same commitment")
			}
			// A password of anything but a known host is still refused.
			migrationFixtures(t, db, `UPDATE secrets SET object_id='elsewhere' WHERE purpose='linux-pkcs12-password'`)
			if plan, err := ReadSplitSecretPlan(t.Context(), splitAuthorityReader(t, db)); plan != nil || err != ErrConflict {
				t.Fatal("accepted a password without a host")
			}
		})
	}
}
