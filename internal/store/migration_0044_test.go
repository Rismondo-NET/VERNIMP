package store

import (
	"testing"
)

func TestTemplateMigrationPreservesLegacyCertificates(t *testing.T) {
	t.Parallel()
	migrations, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	withoutTemplates := make(map[int]string)
	for _, m := range migrations {
		if m.version != 44 {
			withoutTemplates[m.version] = m.name
		}
	}
	if withoutTemplates[37] == "" || withoutTemplates[48] == "" {
		t.Fatal("fixture is missing the AD CS or reports migration")
	}
	latest := migrations[len(migrations)-1].version
	t.Run("upgrade from before templates", func(t *testing.T) {
		t.Parallel()
		testTemplateMigration(t, 43, nil, latest)
	})
	t.Run("fill gap with AD CS and reports installed", func(t *testing.T) {
		t.Parallel()
		testTemplateMigration(t, latest, withoutTemplates, latest)
	})
}

func testTemplateMigration(t *testing.T, from int, installed map[int]string, latest int) {
	t.Helper()
	ctx := t.Context()
	var db *DB
	if installed == nil {
		db = openReferenceAt(t, ctx, from)
	} else {
		db = openReferenceAtWithGap(t, ctx, 43, from, installed)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, stmt := range []string{
		`INSERT INTO ca_profiles(id,name,source,directory_url,environment,created_ms) VALUES('ca1','Existing','vernimp','','lab',0)`,
		`INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES('ca1','root','{"ekuTemplate":"tls_server"}')`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt','Leaf','["leaf.example.test"]','ca1','ecdsa-p256','lab',0)`,
		`INSERT INTO ca_profiles(id,name,source,directory_url,environment,created_ms) VALUES('adcs','Existing AD CS','adcs-agent','','lab',0)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('adcs_leaf','AD CS leaf','["adcs.example.test"]','adcs','ecdsa-p256','lab',0)`,
	} {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if version, err := SchemaVersion(ctx, db.SQL()); err != nil || version != latest {
		t.Fatalf("schema version = %d, want %d (%v)", version, latest, err)
	}
	var index string
	if err := db.SQL().QueryRowContext(ctx, `SELECT name FROM sqlite_schema WHERE type='index' AND name='bindings_by_certificate'`).Scan(&index); err != nil {
		t.Fatalf("reports index missing after template migration: %v", err)
	}
	c, err := GetCertificate(ctx, db.SQL(), "crt")
	if err != nil || c.TemplateID != "" || c.TemplateVersionID != "" || c.Identity != nil || len(c.Names) != 1 || c.Names[0] != "leaf.example.test" {
		t.Fatalf("legacy certificate = %+v, %v", c, err)
	}
	adcs, err := GetCAProfile(ctx, db.SQL(), "adcs")
	if err != nil || adcs.Source != CASourceADCS {
		t.Fatalf("AD CS profile = %+v, %v", adcs, err)
	}
	adcsLeaf, err := GetCertificate(ctx, db.SQL(), "adcs_leaf")
	if err != nil || adcsLeaf.CAProfileID != adcs.ID || adcsLeaf.TemplateID != "" || adcsLeaf.TemplateVersionID != "" || adcsLeaf.Identity != nil {
		t.Fatalf("legacy AD CS certificate = %+v, %v", adcsLeaf, err)
	}
	if rows, err := ListCertificateTemplates(ctx, db.SQL(), adcs.ID); err != nil || len(rows) != 0 {
		t.Fatalf("AD CS templates = %v, %v", rows, err)
	}
	for _, id := range []string{"ca1", "ca2"} {
		if id == "ca2" {
			if err := CreateCAProfile(ctx, db.SQL(), CAProfile{ID: id, Name: "New", Source: CASourceVernimp, Environment: EnvLab}); err != nil {
				t.Fatal(err)
			}
			if err := CreateIssuingCAProfile(ctx, db.SQL(), id, IssuingRoot, `{"ekuTemplate":"tls_server"}`); err != nil {
				t.Fatal(err)
			}
			if err := SeedCertificateTemplates(ctx, db.SQL(), id, ""); err != nil {
				t.Fatal(err)
			}
		}
		rows, err := ListCertificateTemplates(ctx, db.SQL(), id)
		if err != nil || len(rows) != 2 || rows[0].Name != "RDP" || rows[1].Name != "Web server" ||
			rows[0].Version != 1 || rows[1].Version != 1 || rows[1].AllowWildcard {
			t.Fatalf("CA %s templates = %v, %v", id, rows, err)
		}
	}
}
