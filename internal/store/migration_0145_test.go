package store

import "testing"

// After the update no place is known to serve what was found there before.
func TestMigration0145KnowsNoAnswerYet(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 144)
	defer db.Close()
	const sighting = `INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms) VALUES`
	migrationFixtures(t, db, sighting+`('old','network_scan','tls://192.0.2.1:443','192.0.2.1',443,'tls','aa','aa','{}','chain',1,2)`)
	platformOK(t, db.migrate(t.Context()))
	var serving int
	var chain string
	platformOK(t, db.SQL().QueryRowContext(t.Context(), `SELECT serving,chain_pem FROM discovery_sightings WHERE id='old' AND last_seen_ms=2`).Scan(&serving, &chain))
	if serving != 0 || chain != "chain" {
		t.Fatalf("serving %d, chain %q", serving, chain)
	}
	migrationFixtures(t, db, `UPDATE discovery_sightings SET serving=1`)
	if _, err := db.SQL().ExecContext(t.Context(), `UPDATE discovery_sightings SET serving=2`); err == nil {
		t.Fatal("2 was accepted")
	}
}
