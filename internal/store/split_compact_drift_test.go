package store

import "testing"

func TestCheckSplitCompactFreePages(t *testing.T) {
	f := compactCellFixture(t)
	pinned := splitUsersReader(t, f.db)
	f.checkCompact(t, pinned, nil)
	// Allocate and release pages in a disposable table. The logical F profile
	// is unchanged. Neither the fixture nor the checker runs compaction.
	migrationFixtures(t, f.db, `CREATE TABLE main.compact_fixture(v BLOB);
		INSERT INTO main.compact_fixture VALUES(zeroblob(262144)); DROP TABLE main.compact_fixture;`)
	f.checkCompact(t, pinned, nil)
	platformOK(t, pinned.Rollback())
	platformOK(t, f.db.Close())
	fresh := splitUsersReader(t, f.db)
	f.check(t, fresh, f.tenant(), nil)
	var before, after int64
	platformOK(t, fresh.QueryRowContext(t.Context(), `PRAGMA main.freelist_count`).Scan(&before))
	if before <= 0 {
		t.Fatal("fixture did not release pages")
	}
	f.checkCompact(t, fresh, ErrConflict)
	platformOK(t, fresh.QueryRowContext(t.Context(), `PRAGMA main.freelist_count`).Scan(&after))
	if after != before {
		t.Fatal("free page count changed")
	}
}

func TestCheckSplitCompactRegister(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	control := img.openCell(t)
	control.checkCompact(t, splitUsersReader(t, control.db), nil)
	for name, change := range map[string]string{
		"changed":   `changed_ms=0`,
		"orderTag":  `order_tag=zeroblob(31)`,
		"orderBody": `order_body=zeroblob(0)`,
		"phaseTag":  `phase_tag=zeroblob(33)`,
	} {
		t.Run(name, func(t *testing.T) {
			f := img.openCell(t)
			// Do not rely on a generic integrity result to validate the register.
			migrationFixtures(t, f.db, `PRAGMA ignore_check_constraints=ON;
				UPDATE main.split_attempts SET `+change+`; PRAGMA ignore_check_constraints=OFF;`)
			platformOK(t, f.db.Close())
			reader := splitUsersReader(t, f.db)
			f.check(t, reader, f.tenant(), nil)
			f.checkCompact(t, reader, ErrConflict)
		})
	}
}

func TestCheckSplitCompactIntegrityResult(t *testing.T) {
	reader := splitUsersReader(t, open(t))
	for _, tc := range []struct {
		query string
		want  bool
	}{
		{`PRAGMA main.integrity_check`, true},
		{`SELECT 'ok' WHERE 0`, false},
		{`SELECT NULL`, false},
		{`SELECT 'fixture error'`, false},
		{`SELECT 'ok' UNION ALL SELECT 'fixture error'`, false},
		{`SELECT 'ok' UNION ALL SELECT 'ok'`, false},
		{`SELECT 'ok' UNION ALL SELECT abs(-9223372036854775808)`, false},
	} {
		rows, err := reader.QueryContext(t.Context(), tc.query)
		platformOK(t, err)
		if splitCompactIntegrityOK(rows) != tc.want {
			t.Fatalf("unexpected integrity result for %s", tc.query)
		}
	}
}

func TestCheckSplitCompactForeignKey(t *testing.T) {
	f := compactCellFixture(t)
	migrationFixtures(t, f.db, `PRAGMA foreign_keys=OFF;
		UPDATE main.split_attempts SET approval_id='apv_'||lower(hex(randomblob(12))); PRAGMA foreign_keys=ON;`)
	platformOK(t, f.db.Close())
	reader := splitUsersReader(t, f.db)
	var result string
	platformOK(t, reader.QueryRowContext(t.Context(), `PRAGMA main.integrity_check`).Scan(&result))
	if result != "ok" || !inactiveCheck(t.Context(), reader, `SELECT count(*)=1 FROM main.pragma_foreign_key_check(NULL,'main')`) {
		t.Fatal("expected a foreign key violation despite successful integrity check")
	}
	f.checkCompact(t, reader, ErrConflict)
}

func TestCheckSplitCompactReaderState(t *testing.T) {
	f := compactCellFixture(t)
	platformOK(t, f.db.Close())
	for name, statement := range map[string]string{
		"ignore-checks": `PRAGMA ignore_check_constraints=ON`,
		"role":          `CREATE TEMP VIEW database_role AS SELECT * FROM main.database_role`,
		"instance":      `CREATE TEMP TABLE instance AS SELECT * FROM main.instance`,
		"attempt":       `CREATE TEMP VIEW split_attempts AS SELECT * FROM main.split_attempts`,
		"pragma":        `CREATE TEMP TABLE pragma_foreign_key_check(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			reader := splitUsersReader(t, f.db)
			f.checkCompact(t, reader, nil)
			// Only the connection's temporary schema and settings can change:
			// OpenReadOnly keeps the underlying file read-only throughout.
			_, err := reader.ExecContext(t.Context(), `PRAGMA query_only=OFF; `+statement+`; PRAGMA query_only=ON`)
			platformOK(t, err)
			if !inactiveCheck(t.Context(), reader, `PRAGMA query_only`) {
				t.Fatal("reader is not query-only")
			}
			f.checkCompact(t, reader, ErrConflict)
		})
	}
	f.checkCompact(t, splitUsersReader(t, f.db), nil)
}
