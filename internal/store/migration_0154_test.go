package store

import "testing"

// A website that only the computer itself reaches loses the address of its live
// check, also in a delivery that has not ended. What an ended one saw stays.
func TestMigration0154LoopbackPlaces(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 150)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('conn','c','hostagent','192.0.2.1',443,'lab',0)`)
	migrationFixtures(t, db, `INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('system','One','hostagent','conn','lab',0)`)
	migrationFixtures(t, db, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','CA','','lab',0)`)
	migrationFixtures(t, db, `INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,created_ms) VALUES('cert','c','[]','ca','lab','ecdsa-p256',30,0)`)
	migrationFixtures(t, db, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','cert','o','','','','aa',0,1,'1',0)`)
	migrationFixtures(t, db, `INSERT INTO deployments(id,consumer_id,certificate_id,version_id,state,created_ms,updated_ms) VALUES('open','system','cert','v','running',0,0),('ended','system','cert','v','succeeded',0,0),('back','system','cert','v','rolled_back',0,0),('newer','system','cert','v','superseded',0,0)`)
	for id, place := range map[string][2]string{"v4": {"iis", "127.0.0.1"}, "v6": {"iis", "::1"}, "all": {"iis", "*"}, "one": {"iis", "192.0.2.7"}, "other": {"http_sys_app", "127.0.0.1"}} {
		if _, err := db.SQL().ExecContext(t.Context(), `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES(?,'system','conn','cert',?,json_object('ip',?),'["x"]',0)`, id, place[0], place[1]); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(t.Context(), `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,endpoints,state) SELECT d.id,b.id,b.id,b.kind,b.params,b.endpoints,'verified' FROM bindings b,deployments d WHERE b.id=?`, id); err != nil {
			t.Fatal(err)
		}
	}
	platformOK(t, db.migrate(t.Context()))
	for query, want := range map[string]string{
		`SELECT group_concat(id) FROM (SELECT id FROM bindings WHERE endpoints='[]' ORDER BY id)`:                                              "v4,v6",
		`SELECT group_concat(id) FROM (SELECT deployment_id||' '||binding_id AS id FROM deployment_bindings WHERE endpoints='[]' ORDER BY id)`: "open v4,open v6",
		`SELECT group_concat(id) FROM (SELECT deployment_id||' '||binding_id AS id FROM deployment_bindings WHERE state='bound' ORDER BY id)`:  "open v4,open v6",
	} {
		var got string
		if err := db.SQL().QueryRowContext(t.Context(), query).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %q, %v", query, got, err)
		}
	}
}
