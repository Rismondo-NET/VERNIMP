package store

import "testing"

// The lists are read by default. Somebody who switched them off stays off, and
// a result that was switched off does not come back to life.
func TestMigration0169RevocationDefaults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		rows string // key and enabled
		on   bool
		held int // proofs of the hold in the view after the update
	}{
		{"never set up", ``, true, 0},
		{"on", `('adcs-agent','a','r','r',1,'t1',1,1,5,5,900,'{"Base":{"Number":"4"}}')`, true, 1},
		{"off", `('adcs-agent','a','r','r',0,'t1',1,1,5,5,900,'{"Base":{"Number":"4"}}')`, false, 0},
		{"mixed", `('adcs-agent','a','r','r',0,'t1',1,1,5,5,900,'{"Base":{"Number":"4"}}'),('adcs-agent','b','r','r',1,'t2',1,1,5,5,900,'{}')`, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openReferenceAt(t, t.Context(), 168)
			defer db.Close()
			migrationFixtures(t, db, caProfileMigrationFixture, "adcs-agent", "Example CA", "adcs-agent")
			migrationFixtures(t, db, adcsMigrationFixture)
			migrationFixtures(t, db, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
 VALUES('v','adcs_cert','adcs_job','','','','fp',1,900,'ab',1);
 INSERT INTO adcs_revocation_evidence(version_id,ca_profile_id,signer,base_hold_ms,base_unknown) VALUES('v','adcs-agent','a',3,0)`)
			if tc.rows != "" {
				migrationFixtures(t, db, `INSERT INTO adcs_revocation_lists(ca_profile_id,signer,base_review,review,enabled,ticket,due_ms,started_ms,read_ms,published_ms,expires_ms,checkpoint) VALUES`+tc.rows)
			}
			platformOK(t, db.migrate(t.Context()))
			var on bool
			var held, foreign, alive, marks int
			platformOK(t, db.SQL().QueryRowContext(t.Context(), `SELECT crl_checks,(SELECT count(*) FROM adcs_revocation_proofs),
 (SELECT count(*) FROM adcs_revocation_lists WHERE chosen=0 OR address<>'' OR uploaded=1),
 (SELECT count(*) FROM adcs_revocation_lists WHERE enabled=0 AND (read_ms IS NOT NULL OR published_ms IS NOT NULL OR expires_ms IS NOT NULL)),
 (SELECT count(*) FROM adcs_revocation_lists WHERE signer='a' AND checkpoint LIKE '%"4"%')
 FROM adcs_profiles WHERE ca_profile_id='adcs-agent'`).Scan(&on, &held, &foreign, &alive, &marks))
			if on != tc.on || held != tc.held || foreign != 0 || alive != 0 || tc.rows != "" && marks != 1 {
				t.Fatalf("on %t, holds %d, rows without the earlier choice %d, revived rows %d, kept numbers %d", on, held, foreign, alive, marks)
			}
		})
	}
}
