package store

import "testing"

// After the update every place follows its system and no profile answers without
// a label. The own window of a certificate goes with its last place there.
func TestMigration0171PlaceWindows(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 170)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Example CA','https://ca.example.test','lab',1);
		INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,created_ms) VALUES('crt','Mail','["mail.example.test"]','ca','lab','ecdsa-p256',1);
		INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con','Gateway','test','device.invalid',443,'lab',1);
		INSERT INTO consumers(id,name,connection_profile_id,adapter,environment,config,created_ms) VALUES('cns','Gateway','con','test','lab','{}',1);
		INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES
			('smtp','cns','con','crt','smtp','{}','[]',1),('imap','cns','con','crt','imap','{}','[]',2)`)
	platformOK(t, db.migrate(ctx))
	q, pair := db.SQL(), DeliveryPair{ConsumerID: "cns", CertificateID: "crt"}
	window := func(want string) {
		t.Helper()
		if got, err := PairWindow(ctx, q, pair); err != nil || got != want {
			t.Fatalf("own window %q %v, want %q", got, err, want)
		}
	}
	window("")
	own := `{"days":"daily","startUtc":"22:00","endUtc":"04:00"}`
	platformOK(t, SetPairWindow(ctx, q, pair, own))
	// The first place, created before the other, takes nothing with it.
	platformOK(t, DeleteBinding(ctx, q, "smtp"))
	window(own)
	platformOK(t, DeleteBinding(ctx, q, "imap"))
	window("")
	var profiles int
	platformOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM scep_profiles WHERE without_label<>0`).Scan(&profiles))
	if profiles != 0 {
		t.Fatalf("%d profiles answer without a label after the update", profiles)
	}
}
