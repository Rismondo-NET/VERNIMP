package store

import "testing"

func TestCertificateArchiveUpgradePreservesExistingSchedules(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 60, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO ca_profiles(id,name,source,directory_url,environment,created_ms) VALUES('ca','Lab CA','vernimp','','lab',0);
		INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,paused) VALUES
			('one','First','["a.example.test"]','ca','ecdsa-p256','lab',0,0),
			('two','Second','["b.example.test"]','ca','ecdsa-p256','lab',0,1);`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for id, paused := range map[string]bool{"one": false, "two": true} {
		c, err := GetCertificate(ctx, db.SQL(), id)
		if err != nil || c.Paused != paused || c.Archived {
			t.Fatalf("migration changed existing certificate %q: paused=%v archived=%v err=%v", id, c.Paused, c.Archived, err)
		}
	}
	migrationFixtures(t, db, `UPDATE certificates SET archived=1 WHERE id='two'`)
	if _, err := db.SQL().ExecContext(ctx, `UPDATE certificates SET paused=0 WHERE id='two'`); err == nil {
		t.Fatal("resumed an archived certificate")
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := GetCertificate(ctx, db.SQL(), "two")
	if err != nil || !c.Archived || !c.Paused {
		t.Fatalf("archive did not survive a second migration pass: %v", err)
	}
}
