package store

import (
	"strings"
	"testing"
)

// Open and ended reissues stay as they were, with their items and their order.
func TestReplaceCertificatesMigrationKeepsReissues(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 147)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('a','A','','lab',0),('b','B','','lab',0)`)
	migrationFixtures(t, db, `INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,created_ms) VALUES('c','c','[]','a','lab','ecdsa-p256',30,0),
		('d','d','[]','a','lab','ecdsa-p256',30,0),('e','e','[]','a','lab','ecdsa-p256',30,0)`)
	migrationFixtures(t, db, `INSERT INTO ca_reissues(id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms,run,finished_ms)
		VALUES('z','a','b','','stopped','','admin',2,1,3),('y','a','a','rsa-3072','paused','why','admin',1,4,NULL)`)
	migrationFixtures(t, db, `INSERT INTO ca_reissue_items(id,reissue_id,position,certificate_id,version_id,review,approval_id,job_id,run,state,reason)
		VALUES('i','z',0,'c','v','r','','','1','stopped',''),('j','y',0,'c','v','r','apv','','0','waiting','because'),
			('now','y',1,'d','v','r','','','4','ordered',''),('before','y',2,'e','v','r','','','3','ordered',''),('over','z',1,'d','v','r','','','1','ordered','')`)
	if err := db.migrateThrough(ctx, 148, nil); err != nil {
		t.Fatal(err)
	}
	// Failures of an earlier run, or of a reissue that is over, no longer count.
	var counts string
	if err := db.SQL().QueryRowContext(ctx, `SELECT group_concat(id||forgiven||COALESCE(ca_profile_id,''),' ') FROM (SELECT * FROM ca_reissue_items ORDER BY id)`).Scan(&counts); err != nil || counts != "before1a i0 j0 now0a over1b" {
		t.Fatalf("%q, %v", counts, err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := ListCAReissues(ctx, db.SQL(), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != "y" || all[0].CAProfileID != "a" || all[0].Note != "why" || all[0].Run != 4 || all[1].TargetCAProfileID != "b" || all[1].Finished.IsZero() {
		t.Fatalf("after the migration: %+v", all)
	}
	items, err := CAReissueItems(ctx, db.SQL(), "y")
	if err != nil || len(items) != 3 || items[0].ApprovalID != "apv" || items[0].Reason != "because" || items[0].CAProfileID != "" || items[1].CAProfileID != "a" {
		t.Fatalf("%+v, %v", items, err)
	}
	// One open reissue of a CA stays the rule, selections have none.
	const insert = `INSERT INTO ca_reissues(id,ca_profile_id,key_policy,state,actor,created_ms) VALUES`
	if _, err := db.SQL().ExecContext(ctx, insert+`('x','a','','running','admin',0)`); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("a second open reissue of a CA: %v", err)
	}
	migrationFixtures(t, db, insert+`('s1',NULL,'','running','admin',0),('s2',NULL,'','running','admin',0)`)
	// Deleting a reissue still deletes its items.
	migrationFixtures(t, db, `DELETE FROM ca_reissues WHERE id='z'`)
	if items, err := CAReissueItems(ctx, db.SQL(), "z"); err != nil || len(items) != 0 {
		t.Fatalf("%+v, %v", items, err)
	}
	if rows, err := db.SQL().QueryContext(ctx, `PRAGMA foreign_key_check`); err != nil {
		t.Fatal(err)
	} else {
		defer rows.Close()
		if rows.Next() {
			t.Fatal("a reference points nowhere")
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
}
