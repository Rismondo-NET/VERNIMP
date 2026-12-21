package app

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitRegisterHistory(t *testing.T) {
	for _, tc := range []struct {
		name                string
		version             int
		change              string
		legacyOK, currentOK bool
	}{
		{"prior", 102, "", true, false},
		{"gap", 102, "INSERT INTO schema_migrations VALUES(104,'0104_fixture.sql',0)", true, false},
		{"unrecorded", 102, "CREATE TABLE split_attempts (id TEXT)", false, false},
		{"unrecordedGap", 102, "CREATE TABLE split_attempts (id TEXT); INSERT INTO schema_migrations VALUES(104,'0104_fixture.sql',0)", false, false},
		{"shadow", 102, "CREATE VIEW SPLIT_ATTEMPTS AS SELECT 1 WHERE 0", false, false},
		{"wrongName", 102, "CREATE TABLE split_attempts (id TEXT); INSERT INTO schema_migrations VALUES(103,'0103_fixture.sql',0)", false, false},
		{"current", 103, "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			db, err := store.OpenMigrationReference(ctx, tc.version, nil)
			splitCheck(t, err)
			defer func() { splitCheck(t, db.Close()) }()
			if tc.change != "" {
				_, err = db.SQL().ExecContext(ctx, tc.change)
				splitCheck(t, err)
			}
			for _, legacy := range []bool{false, true} {
				want := tc.currentOK || legacy && tc.legacyOK
				err = requireNoSplitAttempt(ctx, db, legacy)
				if (err == nil) != want || err != nil && !errors.Is(err, tenancy.ErrUnavailable) {
					t.Fatalf("legacy=%v, allowed=%v, want %v", legacy, err == nil, want)
				}
			}
		})
	}
}
