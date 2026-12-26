package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

// A generation counts the registration authorities that it signed, and no other
// one. A former generation is also served until its last list has ended.
func TestMigration0157CountsRegistrationAuthorities(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 155)
	defer db.Close()
	const day = 86400000
	migrationFixtures(t, db, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('ca','CA','','lab',0,'vernimp'),('other','Other','','lab',0,'vernimp')`)
	migrationFixtures(t, db, `INSERT INTO issuing_ca_profiles VALUES('ca','root','{"crlValidityDays":2}'),('other','root','{}')`)
	migrationFixtures(t, db, `INSERT INTO secrets(id,object_id,purpose,created_ms,key_version,wrapped_dek,ciphertext) VALUES('sec_000000000000000000000001','x','x',0,1,zeroblob(1),zeroblob(1))`)
	for _, g := range []struct {
		id, ca           string
		number, active   int
		lastLeaf, served any
	}{
		{"ca-g1", "ca", 1, 0, nil, 4 * day},
		{"ca-g2", "ca", 2, 0, 90 * day, 92 * day},
		{"ca-g3", "ca", 3, 1, 5 * day, nil},
		{"ca-g11", "ca", 11, 0, 5 * day, 7 * day},
		{"other-g1", "other", 1, 1, nil, nil},
	} {
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO issuing_ca_generations(id,ca_profile_id,generation,active,key_secret_id,cert_der,chain_pem,issuer_url,crl_url,not_after_ms,
			crl_der,crl_number,crl_this_update_ms,crl_next_update_ms,crl_refresh_ms,last_leaf_expiry_ms,serve_until_ms)
			VALUES(?1,?2,?3,?4,'sec_000000000000000000000001',zeroblob(0),'','','http://pki.example.test/pki/'||?1||'.crl',?5,zeroblob(0),1,0,0,0,?6,?7)`,
			g.id, g.ca, g.number, g.active, 1000*day, g.lastLeaf, g.served); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	platformOK(t, err)
	for i, c := range []struct {
		profile, ca, list string
		days              int
		retired           any
	}{
		{"p1", "ca", "ca-g1", 30, 1},
		{"p2", "ca", "ca-g1", 40, 1},
		{"p3", "ca", "ca-g2", 60, 1}, // ends before the last counted one
		{"p4", "ca", "ca-g3", 80, nil},
		{"p5", "other", "", 300, nil}, // signed itself, because its CA signs none
	} {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotAfter: time.UnixMilli(int64(c.days) * day)}
		if c.list != "" {
			leaf.CRLDistributionPoints = []string{"http://pki.example.test/pki/" + c.list + ".crl"}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
		platformOK(t, err)
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES(?1,?1,?2,'lab','{}','test',0,0)`, c.profile, c.ca); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO scep_credentials(id,profile_id,kind,secret_id,cert_der,not_after_ms,created_ms,retired_ms) VALUES(?1,?1,'ra','sec_000000000000000000000001',?2,?3,0,?4)`,
			c.profile, der, c.days*day, c.retired); err != nil {
			t.Fatal(err)
		}
	}
	platformOK(t, db.migrate(ctx))
	for id, want := range map[string][2]int64{"ca-g1": {40, 42}, "ca-g2": {90, 92}, "ca-g3": {80, 0}, "ca-g11": {5, 7}, "other-g1": {0, 0}} {
		var got [2]int64
		if err := db.SQL().QueryRowContext(ctx, `SELECT COALESCE(last_leaf_expiry_ms,0)/86400000,COALESCE(serve_until_ms,0)/86400000 FROM issuing_ca_generations WHERE id=?`, id).Scan(&got[0], &got[1]); err != nil || got != want {
			t.Errorf("%s: last certificate and end of service on day %v, want %v (%v)", id, got, want, err)
		}
	}
}
