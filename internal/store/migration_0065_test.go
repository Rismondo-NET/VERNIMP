package store

import "testing"

// Migration 0065 leaves existing certificates unrestricted, and the
// pre-authorized-only flag is accepted only on entries without DNS profiles.
func TestACMEPreauthorizedOnlyUpgradeAndRoundTrip(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 64, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO ca_profiles(id,name,source,directory_url,environment,created_ms) VALUES('ca','Lab CA','vernimp','','lab',0);
		INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,environment,created_ms) VALUES
			('old','Old','["a.example.test"]','ca','["dns"]','ecdsa-p256','lab',0);`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	if c, err := GetCertificate(ctx, q, "old"); err != nil || c.ACMEPreauthorizedOnly || len(c.DNSProfileIDs) != 1 {
		t.Fatalf("upgrade changed an existing certificate: %+v %v", c, err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE certificates SET acme_preauthorized_only=1 WHERE id='old'`); err == nil {
		t.Fatal("restricted a certificate that names DNS profiles")
	}
	if _, err := q.ExecContext(ctx, `UPDATE certificates SET acme_preauthorized_only=2, dns_profile_ids='[]' WHERE id='old'`); err == nil {
		t.Fatal("stored a non-boolean flag")
	}

	for _, c := range []Certificate{
		{ID: "nil", Name: "Nil", Names: []string{"b.example.test"}, CAProfileID: "ca", KeyPolicy: "ecdsa-p256", Environment: "lab", ACMEPreauthorizedOnly: true},
		{ID: "empty", Name: "Empty", Names: []string{"c.example.test"}, CAProfileID: "ca", DNSProfileIDs: []string{}, KeyPolicy: "ecdsa-p256", Environment: "lab", ACMEPreauthorizedOnly: true},
	} {
		if err := CreateCertificate(ctx, q, c); err != nil {
			t.Fatalf("create %s: %v", c.ID, err)
		}
		if got, err := GetCertificate(ctx, q, c.ID); err != nil || !got.ACMEPreauthorizedOnly || len(got.DNSProfileIDs) != 0 {
			t.Fatalf("round trip %s: %+v %v", c.ID, got, err)
		}
	}
	bad := Certificate{ID: "bad", Name: "Bad", Names: []string{"d.example.test"}, CAProfileID: "ca", DNSProfileIDs: []string{"dns"},
		KeyPolicy: "ecdsa-p256", Environment: "lab", ACMEPreauthorizedOnly: true}
	if err := CreateCertificate(ctx, q, bad); err == nil {
		t.Fatal("created a restricted certificate with DNS profiles")
	}
	if _, err := q.ExecContext(ctx, `UPDATE certificates SET dns_profile_ids='["dns"]' WHERE id='empty'`); err == nil {
		t.Fatal("added DNS profiles to a restricted certificate")
	}
	list, err := ListCertificates(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	flags := map[string]bool{}
	for _, c := range list {
		flags[c.ID] = c.ACMEPreauthorizedOnly
	}
	if len(flags) != 3 || flags["old"] || !flags["nil"] || !flags["empty"] {
		t.Fatalf("list flags: %v", flags)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
}
