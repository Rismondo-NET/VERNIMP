package store

import (
	"strings"
	"testing"
)

func TestVersionIndexReadsOnlyWhatWasAdded(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	q := db.SQL()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := q.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	add := func(id, certificate, fingerprint, serial string) {
		t.Helper()
		exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,serial,not_before_ms,not_after_ms,created_ms) VALUES(?,?,?,'','','',?,?,0,0,0)`, id, certificate, id, fingerprint, serial)
	}
	exec(`PRAGMA foreign_keys=OFF`)
	var index VersionIndex
	find := func(digits string, prefix bool) string {
		t.Helper()
		minPrefix := 8
		if !prefix {
			minPrefix = len(digits) + 1
		}
		marks, err := index.Find(ctx, q, digits, minPrefix)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, m := range marks {
			ids = append(ids, m.ID)
		}
		return strings.Join(ids, " ")
	}
	if got := find("aabbccdd", true); got != "" {
		t.Fatalf("empty table: %s", got)
	}
	add("v1", "c1", "AABBCCDD00", "ABC")
	add("v2", "c1", "aabbccdd11", "")
	for _, tt := range []struct {
		digits string
		prefix bool
		want   string
	}{
		{"aabbccdd", true, "v1 v2"},
		{"aabbccdd1", true, "v2"},
		{"aabb", false, ""},
		{"abc", false, "v1"},  // a complete serial of any length
		{"0abc", false, "v1"}, // and with the zero it is shown with elsewhere
		{"ab", false, ""},
		{"00000000", true, ""}, // not every serial, nor the missing one
		{"0", false, ""},
	} {
		if got := find(tt.digits, tt.prefix); got != tt.want {
			t.Errorf("%s: found %q, want %q", tt.digits, got, tt.want)
		}
	}
	add("v3", "c2", "aabbccdd22", "1")
	if got := find("aabbccdd", true); got != "v1 v2 v3" || len(index.marks) != 3 {
		t.Errorf("after one more: %q, %d kept", got, len(index.marks))
	}
	// Leading zeros pad a short serial; they do not make it long enough for a
	// prefix. 00000001 is serial 1 only, not every serial that starts with 1.
	add("v4", "c3", "eeff", "1a2b3c4d5e")
	for digits, want := range map[string]string{"00000001": "v3", "000000001a2b3c4d": "v4", "1a2b3c4d": "v4"} {
		marks, err := index.Find(ctx, q, digits, 8)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, m := range marks {
			ids = append(ids, m.ID)
		}
		if got := strings.Join(ids, " "); got != want {
			t.Errorf("%s: found %q, want %q", digits, got, want)
		}
	}
	for i, want := range []int{1, 2, 1} {
		if n, err := VersionNumber(ctx, q, index.marks[i]); err != nil || n != want {
			t.Errorf("number of %s: %d, %v", index.marks[i].ID, n, err)
		}
	}
}

// The tables that only grow are read through an index or from their end.
func TestSearchReadsGrowingTablesByIndex(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	for query, want := range map[string]string{
		`SELECT rowid,id FROM versions WHERE rowid>0 ORDER BY rowid`:                                                                             "INTEGER PRIMARY KEY (rowid>?)",
		`SELECT count(*) FROM versions v, versions w WHERE w.id='v' AND v.certificate_id='c' AND (v.created_ms,v.rowid)<=(w.created_ms,w.rowid)`: "versions_by_certificate",
		strings.Replace(strings.Replace(`SELECT id FROM certificate_requests WHERE `+requestVisible, "?", "'u'", 1), "?", "'[]'", 1):             "requests_by_requester",
	} {
		rows, err := db.SQL().QueryContext(ctx, `EXPLAIN QUERY PLAN `+query)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(detail + "\n")
		}
		rows.Close()
		if !strings.Contains(plan.String(), want) {
			t.Errorf("%s\nreads %s", query, plan.String())
		}
	}
}

// Only a certificate row is shortened. A user or host whose display name ends
// like an empty tombstone keeps it.
func TestCertificateDisplayNameNeedsTheCertificate(t *testing.T) {
	for _, tt := range []struct{ id, name, want string }{
		{"cert_1", "Web (deleted cert_1)", "Web (deleted)"},
		{"cert_1", "Web (deleted cert_2)", "Web (deleted cert_2)"},
		{"", "Kim (deleted )", "Kim (deleted )"},
		{"", "Kim", "Kim"},
	} {
		if got := CertificateDisplayName(tt.id, tt.name); got != tt.want {
			t.Errorf("%q, %q: %q, want %q", tt.id, tt.name, got, tt.want)
		}
	}
}
