package store

import (
	"fmt"
	"testing"
)

// A replacement in progress keeps what it counted: a held CA stays held, what a
// person forgave does not come back, and a success still ended the row.
func TestMigration0152KeepsTheFailuresOfAReplacementInProgress(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 150)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO ca_reissues(id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms,run) VALUES('r',NULL,NULL,'','running','','admin',0,1)`)
	n := 0
	order := func(ca, state string, forgiven int) {
		n++
		migrationFixtures(t, db, fmt.Sprintf(`INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,created_ms) VALUES('c%[1]d','c%[1]d','[]','%[2]s','lab','ecdsa-p256',30,0)`, n, ca))
		migrationFixtures(t, db, fmt.Sprintf(`INSERT INTO jobs(id,kind,subject_type,subject_id,idempotency_key,state,created_ms,updated_ms,next_run_ms) VALUES('j%[1]d','issue','certificate','c%[1]d','k%[1]d','%[2]s',0,%[1]d,0)`, n, state))
		migrationFixtures(t, db, fmt.Sprintf(`INSERT INTO ca_reissue_items(id,reissue_id,position,certificate_id,version_id,review,approval_id,job_id,state,reason,ca_profile_id,forgiven)
			VALUES('i%[1]d','r',%[1]d,'c%[1]d','v','x','','j%[1]d','ordered','','%[2]s',%[3]d)`, n, ca, forgiven))
	}
	for _, ca := range []string{"held", "success", "forgiven", "quiet"} {
		migrationFixtures(t, db, fmt.Sprintf(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('%[1]s','%[1]s','','lab',0)`, ca))
	}
	for i := range 5 {
		order("held", []string{"failed", "needs_attention"}[i%2], 0)
	}
	order("held", "running", 0)
	for _, state := range []string{"failed", "failed", "succeeded", "failed"} {
		order("success", state, 0)
	}
	order("forgiven", "failed", 1)
	order("forgiven", "failed", 0)
	platformOK(t, db.migrate(ctx))

	expect := func(when string, want map[string]int) {
		t.Helper()
		for ca, count := range want {
			if got, err := ReissueFailures(ctx, db.SQL(), ca); err != nil || got != count {
				t.Errorf("%s, %s: %d failures, want %d (%v)", when, ca, got, count, err)
			}
		}
	}
	expect("after the update", map[string]int{"held": 5, "success": 1, "forgiven": 1, "quiet": 0})
	// The order that was open during the update counts when it ends, and does not
	// end the hold.
	migrationFixtures(t, db, `UPDATE jobs SET state='succeeded' WHERE id='j6'`)
	migrationFixtures(t, db, `UPDATE jobs SET state='queued' WHERE id='j9'`)
	migrationFixtures(t, db, `UPDATE jobs SET state='succeeded' WHERE id='j9'`)
	expect("after the next ends", map[string]int{"held": 5, "success": 0})
	items, err := CAReissueItems(ctx, db.SQL(), "r")
	if err != nil || len(items) != n || items[5].JobID != "j6" || items[5].CAProfileID != "held" {
		t.Fatalf("%d items, %v", len(items), err)
	}
	var broken int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&broken); err != nil || broken != 0 {
		t.Fatalf("%d references point nowhere, %v", broken, err)
	}
}
