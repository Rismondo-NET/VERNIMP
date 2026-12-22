package store

import (
	"context"
	"database/sql"
	"slices"
	"testing"
)

func TestStageSplitSAMLAccountsBinding(t *testing.T) {
	t.Parallel()
	f := newSAMLAccountStage(t)
	from, writer := splitUsersReader(t, f.source), inventoryTx(t, f.writerDB(t).SQL())
	variants := map[string]func(*samlAccountStage){
		"nil":          func(v *samlAccountStage) { v.want = nil },
		"empty":        func(v *samlAccountStage) { v.want = v.want[:0] },
		"missing":      func(v *samlAccountStage) { v.want = v.want[:4] },
		"extra":        func(v *samlAccountStage) { v.want = append(v.want, v.want[0]) },
		"duplicate":    func(v *samlAccountStage) { v.want[4] = v.want[0] },
		"reordered":    func(v *samlAccountStage) { v.want[0], v.want[1] = v.want[1], v.want[0] },
		"identity":     func(v *samlAccountStage) { v.want[4].UserID = NewID("usr") },
		"subject":      func(v *samlAccountStage) { v.want[4].IDPSubject = directoryOther },
		"issuer":       func(v *samlAccountStage) { v.want[4].IDPTenant = directoryOther },
		"unknown":      func(v *samlAccountStage) { v.want[4].State = SplitSAMLAccountUnknown },
		"enabled":      func(v *samlAccountStage) { v.want[4].State = SplitSAMLAccountEnabled },
		"disabled":     func(v *samlAccountStage) { v.want[0].State = SplitSAMLAccountDisabled },
		"installation": func(v *samlAccountStage) { v.id = NewID("inst") },
		"settings":     func(v *samlAccountStage) { v.settings.SAMLSigningCertificate += " " },
	}
	for _, phase := range []string{"write", "read"} {
		target, action := writer, samlAccountStage.stage
		if phase == "read" {
			platformOK(t, f.stage(t, from, writer))
			platformOK(t, writer.Commit())
			target, action = splitUsersReader(t, f.target), samlAccountStage.check
			platformOK(t, action(f, t, from, target))
		}
		for name, change := range variants {
			t.Run(phase+"/"+name, func(t *testing.T) {
				v := f
				v.want = slices.Clone(f.want)
				change(&v)
				if action(v, t, from, target) != ErrConflict || transientChanges(t, target) != 0 || transientChanges(t, from) != 0 {
					t.Fatal("expected exact independent binding without changes")
				}
			})
		}
	}
}

func TestStageSplitSAMLAccountsInputs(t *testing.T) {
	ctx := t.Context()
	f := newSAMLAccountStage(t)
	from, writer := splitUsersReader(t, f.source), inventoryTx(t, f.writerDB(t).SQL())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse := func(ctx context.Context, source, target *sql.Tx, directory string) {
		t.Helper()
		if StageSplitSAMLAccounts(ctx, source, target, f.id, directory, f.settings, f.want) != ErrConflict ||
			transientChanges(t, writer) != 0 || transientChanges(t, from) != 0 {
			t.Fatal("expected neutral refusal before writing")
		}
	}
	refuse(nil, from, writer, cellTestDirectory)
	refuse(canceled, from, writer, cellTestDirectory)
	refuse(ctx, nil, writer, cellTestDirectory)
	refuse(ctx, from, nil, cellTestDirectory)
	refuse(ctx, writer, writer, cellTestDirectory)
	refuse(ctx, from, splitUsersReader(t, f.target), cellTestDirectory)
	refuse(ctx, inventoryTx(t, f.source.SQL()), writer, cellTestDirectory)
	refuse(ctx, from, writer, "other")
	for _, p := range []string{"query_only", "read_uncommitted", "defer_foreign_keys", "ignore_check_constraints"} {
		_, err := writer.ExecContext(ctx, `PRAGMA `+p+`=ON`)
		platformOK(t, err)
		refuse(ctx, from, writer, cellTestDirectory)
		_, err = writer.ExecContext(ctx, `PRAGMA `+p+`=OFF`)
		platformOK(t, err)
	}
	_, err := writer.ExecContext(ctx, `CREATE TEMP TRIGGER extra AFTER INSERT ON main.users BEGIN SELECT 1; END`)
	platformOK(t, err)
	refuse(ctx, from, writer, cellTestDirectory)
	platformOK(t, writer.Rollback())
	if f.stage(t, from, writer) != ErrConflict {
		t.Fatal("accepted ended transaction")
	}
	unsafe := f.writerDB(t)
	migrationFixtures(t, unsafe, `PRAGMA foreign_keys=OFF`)
	writer = inventoryTx(t, unsafe.SQL())
	if inactiveCheck(ctx, writer, `PRAGMA foreign_keys`) {
		t.Fatal("expected foreign keys off in test writer")
	}
	refuse(ctx, from, writer, cellTestDirectory)
	platformOK(t, writer.Rollback())
	writer = inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stage(t, from, writer))
	_, err = writer.ExecContext(ctx, `PRAGMA query_only=ON`)
	platformOK(t, err)
	if f.check(t, from, writer) != ErrConflict {
		t.Fatal("accepted writer switched to query-only")
	}
}

func TestStageSplitSAMLAccountsTarget(t *testing.T) {
	t.Parallel()
	f := newSAMLAccountStage(t)
	from := splitUsersReader(t, f.source)
	image := takeSplitImage(t, inactiveFixture{}, f.target)
	for name, change := range map[string]string{
		"local":          splitUsersFixture,
		"external":       samlFixtureUser,
		"settings":       `UPDATE sign_in_settings SET version=version+1`,
		"missing":        `DELETE FROM sign_in_settings`,
		"envelope":       `UPDATE secrets SET ciphertext=randomblob(45) WHERE purpose='console-key'`,
		"policy":         `UPDATE access_policy SET grants_disabled=0`,
		"published":      `UPDATE database_role SET preparing=0`,
		"instance":       `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"flow":           splitAccessFlow,
		"audit":          splitUpdateAudit + `(1,'system','platform.preparing','instance','fixture','ok','{}','','fixture')`,
		"registry":       `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms) VALUES('` + projectTenant + `','Default',1,'active',1,104,5,5)`,
		"prior-actor":    `UPDATE setup_guide SET updated_by='` + f.want[0].UserID + `'`,
		"insert-trigger": `CREATE TRIGGER extra AFTER INSERT ON users BEGIN SELECT 1; END`,
		"lost-trigger":   `DROP TRIGGER sign_in_clear_test_on_disable`,
		"identity-index": `DROP INDEX users_identity`,
		"layout":         `ALTER TABLE users ADD COLUMN extra TEXT`,
		"teams":          `INSERT INTO teams(id,name) VALUES('t','Fixture')`,
		"incoming":       `ALTER TABLE device_requests ADD COLUMN fixture TEXT REFERENCES users(username)`,
		"pragma-shadow":  `CREATE VIEW pragma_foreign_key_check AS SELECT 1`,
		"orphan":         `PRAGMA foreign_keys=OFF; INSERT INTO tenant_members VALUES('` + f.want[0].UserID + `','platform',NULL,'admin',1); PRAGMA foreign_keys=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			v := f
			v.target = openStoreImage(t, image.data)
			migrationFixtures(t, v.target, change)
			writer := inventoryTx(t, v.writerDB(t).SQL())
			if v.stage(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 {
				t.Fatal("accepted changed target or wrote before refusing it")
			}
		})
	}
	f.target = openStoreImage(t, image.data)
	platformOK(t, f.stage(t, from, inventoryTx(t, f.writerDB(t).SQL())))
}
