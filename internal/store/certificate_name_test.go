package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnrolledCertificatesAreCalledByTheirHost(t *testing.T) {
	ctx := t.Context()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "names.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	q := db.SQL()
	name := func(id string) (n string) {
		t.Helper()
		if err := q.QueryRowContext(ctx, `SELECT name FROM certificates WHERE id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','ca','','lab',0)`); err != nil {
		t.Fatal(err)
	}
	create := func(id, called, host string) {
		t.Helper()
		if err := CreateCertificate(ctx, q, Certificate{ID: id, Name: called, Names: []string{host}, CAProfileID: "ca", Environment: "lab"}); err != nil {
			t.Fatal(err)
		}
	}
	const host = "printer.example.test"
	for i, want := range []string{host, host + " (2)", host + " (3)"} {
		id := string(rune('a' + i))
		create(id, host+" ("+id+")", host)
		if got := name(id); got != want {
			t.Fatalf("certificate %s is called %q, want %q", id, got, want)
		}
	}
	create("named", "Front desk", host)
	create("other", "printer.example.test.lan (other)", "printer.example.test.lan")
	if name("named") != "Front desk" || name("other") != "printer.example.test.lan" {
		t.Fatal("another name was changed")
	}

	// What older releases wrote.
	old := func(id, called, names string) {
		t.Helper()
		if _, err := q.ExecContext(ctx, `INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,renew_before_days,environment,created_ms)
			VALUES(?,?,?,'ca','[]','',30,'lab',0)`, id, called, names); err != nil {
			t.Fatal(err)
		}
	}
	old("cert_1", "scanner.example.test (cert_1)", `["scanner.example.test"]`)
	old("cert_2", "scanner.example.test (cert_2)", `["scanner.example.test"]`)
	old("cert_3", "plotter.example.test (cert_3)", `["plotter.example.test"]`)
	old("cert_4", "plotter.example.test", `["else.example.test"]`)
	old("cert_5", "approved.example.test (cert_5)", `["approved.example.test"]`)
	old("cert_7", "label.example.test (cert_7)", `["label.example.test"]`)
	old("cert_8", "label.example.test", `["else.example.test"]`)
	old("cert_9", "label.example.test (2)", `["else.example.test"]`)
	old("cert_6", "chosen (cert_6)", `["else.example.test"]`)
	if _, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,objects,certificate_id,binding_ids,created_by,created_ms,expires_ms)
		VALUES('apr','standing','active','','{}','cert_5','[]','usr',0,0)`); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile("migrations/0133_retired_profiles_and_certificate_names.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, script, found := strings.Cut(string(file), "CREATE TEMP TABLE")
	if !found {
		t.Fatal("the migration no longer renames certificates")
	}
	script = "CREATE TEMP TABLE" + script
	if err := db.Tx(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, script); return err }); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"cert_1": "scanner.example.test", "cert_2": "scanner.example.test (2)", "cert_3": "plotter.example.test (2)",
		"cert_4": "plotter.example.test", "cert_5": "approved.example.test (cert_5)", "cert_6": "chosen (cert_6)", "cert_7": "label.example.test (3)", "a": host, "b": host + " (2)"} {
		if got := name(id); got != want {
			t.Errorf("%s is called %q after the update, want %q", id, got, want)
		}
	}
}
