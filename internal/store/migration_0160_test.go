package store

import (
	"database/sql"
	"testing"
)

// Every choice from before still means quiet. Only a service can be watched.
func TestMigration0160KeepsChoicesQuiet(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 159)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('host','app01.example.test','192.0.2.1','lab','fp','active',1,X'')`)
	migrationFixtures(t, db, `INSERT INTO host_certificate_choices(id,host_id,covers,value,actor,created_ms) VALUES('a',NULL,'service','entra_connector','alex',5),('b','host','computer','','kim',7)`)
	platformOK(t, db.migrate(t.Context()))
	choices, err := HostCertificateChoices(t.Context(), db.SQL())
	platformOK(t, err)
	if len(choices) != 2 || choices[0].Watch || choices[1].Watch || choices[1].Actor != "alex" {
		t.Fatalf("the choices after the update: %+v", choices)
	}
	for _, refused := range []string{`('c','host','computer','',1,'x',1)`, `('d',NULL,'issuer','Example CA',1,'x',1)`, `('e',NULL,'service','nps',2,'x',1)`} {
		if _, err := db.SQL().ExecContext(t.Context(), `INSERT INTO host_certificate_choices(id,host_id,covers,value,watch,actor,created_ms) VALUES`+refused); err == nil {
			t.Errorf("%s was accepted", refused)
		}
	}
	platformOK(t, db.Tx(t.Context(), func(tx *sql.Tx) error {
		changed, err := SetServiceWatch(t.Context(), tx, HostCertificateChoice{Covers: CoversService, Value: "entra_connector", Watch: true, Actor: "kim", Created: T(9)})
		if !changed {
			t.Error("the older choice was not replaced")
		}
		return err
	}))
	choices, err = HostCertificateChoices(t.Context(), db.SQL())
	if platformOK(t, err); len(choices) != 2 || !choices[0].Watch || choices[0].Actor != "kim" {
		t.Fatalf("after the service was watched: %+v", choices)
	}
}
