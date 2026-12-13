package store

import (
	"path/filepath"
	"testing"
)

func TestDiscoveryMigrationFillsGapInMainSchema(t *testing.T) {
	ctx := t.Context()
	const mainVersion = 25
	migrations, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	installed := map[int]string{}
	for _, m := range migrations {
		if m.version <= mainVersion && m.version != 19 {
			installed[m.version] = m.name
		}
	}
	ref, err := OpenMigrationReference(ctx, mainVersion, installed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ref.Close() })
	path := filepath.Join(t.TempDir(), "main.db")
	if _, err := ref.SQL().ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var applied int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version IN (19,25)`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 2 {
		t.Fatal("0019 must apply even when main already recorded 0025")
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO discovery_sightings
		(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms,ct_tbs)
		VALUES('new','ct_crtsh','ct:ct_crtsh','',0,'','fingerprint','spki','{}','',0,0,'tbs')`); err != nil {
		t.Fatalf("the upgrade must create the current discovery schema: %v", err)
	}
}
