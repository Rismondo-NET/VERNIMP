package dnsprovider

import (
	"database/sql"
	"slices"
	"testing"

	_ "modernc.org/sqlite"
)

func TestOutstandingChallengesRequireUnambiguousProfileAndCreatedState(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(t.Context(), `CREATE TABLE dns_records (dns_profile_id TEXT, name TEXT, value TEXT, state TEXT)`); err != nil {
		t.Fatal(err)
	}
	owner := "_acme-challenge.example.test."
	add := func(profile, name, value, state string) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), `INSERT INTO dns_records VALUES (?, ?, ?, ?)`, profile, name, value, state); err != nil {
			t.Fatal(err)
		}
	}
	check := func(removing string, want ...string) {
		t.Helper()
		got, err := outstandingChallenges(t.Context(), db, owner, removing)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("outstanding challenges = %v, %v, want %v", got, err, want)
		}
	}
	add("our-profile", owner, "outgoing", "planned")
	add("our-profile", owner, "confirmed", "created")
	add("our-profile", owner, "confirmed", "created")
	add("our-profile", owner, "unconfirmed", "planned")
	add("our-profile", owner, "cleaned", "removed")
	add("our-profile", "_acme-challenge.other.example.test.", "different-owner", "created")
	add("other-profile", owner, "unrelated-profile", "created")
	add("other-profile", owner, "outgoing", "removed")
	check("outgoing", "confirmed")
	check("unrecorded")
	add("other-profile", owner, "outgoing", "created")
	check("outgoing")
}
