package store

import "testing"

// What an administrator chose before stays quiet, for the same certificates.
func TestMigration0144KeepsChoices(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 140)
	defer db.Close()
	const leaf = "aa11111111111111111111111111111111111111111111111111111111111111"
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('host','agent.example.test','192.0.2.1','lab','fp','active',1,X'')`)
	migrationFixtures(t, db, `INSERT INTO host_certificate_choices(host_id,fingerprint,actor,created_ms) VALUES('host','','alex',5),('host',?,'kim',7)`, leaf)
	platformOK(t, db.migrate(t.Context()))
	choices, err := HostCertificateChoices(t.Context(), db.SQL())
	platformOK(t, err)
	if len(choices) != 2 || choices[0].Covers != CoversCertificate || choices[0].Value != leaf || choices[0].Actor != "kim" || !choices[0].Created.Equal(T(7)) ||
		choices[1].Covers != CoversComputer || choices[1].Value != "" || choices[1].HostID != "host" || choices[1].Hostname != "agent.example.test" {
		t.Fatalf("the choices after the update: %+v", choices)
	}
	for _, refused := range []string{
		`('a',NULL,'computer','','x',1)`, `('c','host','certificate','abc','x',1)`,
		`('d',NULL,'service','','x',1)`, `('e','host','computer','','x',1)`, `('f','host','place','x','x',1)`,
	} {
		if _, err := db.SQL().ExecContext(t.Context(), `INSERT INTO host_certificate_choices(id,host_id,covers,value,actor,created_ms) VALUES`+refused); err == nil {
			t.Errorf("%s was accepted", refused)
		}
	}
	migrationFixtures(t, db, `INSERT INTO host_certificate_choices(id,host_id,covers,value,actor,created_ms) VALUES('g',NULL,'service','nps','x',1)`)
	migrationFixtures(t, db, `DELETE FROM worker_hosts`)
	if choices, err = HostCertificateChoices(t.Context(), db.SQL()); err != nil || len(choices) != 1 || choices[0].HostID != "" {
		t.Fatalf("only what counts for every computer outlives one: %+v %v", choices, err)
	}
}
