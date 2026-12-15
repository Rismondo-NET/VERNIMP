package store

import (
	"strings"
	"testing"
)

func TestInstalledVersionsIncludeHistoricalAndSharedRecords(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := open(t)
	c, now := seedCert(t, db)
	c.ID = "first"
	c.Name = "first"
	if err := insertLegacyCertificate(ctx, db.SQL(), c); err != nil {
		t.Fatal(err)
	}
	c.ID = "second"
	c.Name = "second"
	if err := insertLegacyCertificate(ctx, db.SQL(), c); err != nil {
		t.Fatal(err)
	}
	old := strings.Repeat("a", 64)
	current := strings.Repeat("b", 64)
	for _, v := range []Version{
		{ID: "old", CertificateID: "first", Fingerprint: old},
		{ID: "copy", CertificateID: "first", Fingerprint: old},
		{ID: "latest", CertificateID: "first", Fingerprint: current},
		{ID: "other", CertificateID: "second", Fingerprint: old},
	} {
		v.OrderID = v.ID
		v.Created = now
		if err := CreateVersion(ctx, db.SQL(), v); err != nil {
			t.Fatal(err)
		}
	}
	read := func(fingerprints ...string) []InstalledVersion {
		t.Helper()
		rows, err := InstalledVersions(ctx, db.SQL(), fingerprints)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if rows := read(old, old); len(rows) != 2 || rows[0].CertificateID != "first" || rows[1].CertificateID != "second" || rows[0].Fingerprint != old {
		t.Fatalf("historical and shared records: %+v", rows)
	}
	if _, err := db.SQL().ExecContext(ctx, "UPDATE certificates SET paused=1, archived=1 WHERE id='second'"); err != nil {
		t.Fatal(err)
	}
	if rows := read(old); len(rows) != 1 || rows[0].CertificateID != "first" {
		t.Fatalf("archive visibility: %+v", rows)
	}
	if len(read()) != 0 || len(read(old[:12])) != 0 {
		t.Fatal("empty or partial fingerprint matched")
	}
}
