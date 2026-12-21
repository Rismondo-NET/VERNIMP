package store

import "testing"

func TestCheckStagedSplitSAMLUsersDrift(t *testing.T) {
	t.Parallel()
	f := newSAMLLocalStage(t)
	from, writer := f.checkedSource(t), inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stageLocal(t, from, writer))
	platformOK(t, writer.Commit())
	platformOK(t, from.Rollback())
	from = splitUsersReader(t, f.source)
	image := takeSplitImage(t, inactiveFixture{}, f.target)
	changes := map[string]string{
		"missing":        `DELETE FROM users WHERE id='c'`,
		"extra":          `INSERT INTO users(id,username,password_hash,role,disabled,retired,created_ms) VALUES('z','extra','','viewer',1,1,1)`,
		"swapped-set":    `UPDATE users SET idp_tenant='',idp_subject='',retired=1,username='gone2' WHERE idp_subject<>'' AND disabled=1`,
		"external-state": `UPDATE users SET disabled=0 WHERE idp_subject<>''`,
		"external-fact":  `UPDATE users SET display_name='fixture' WHERE idp_subject<>''`,
		"external-role":  `UPDATE users SET request_only=0,role='admin' WHERE idp_subject<>''`,
		"disabled":       `UPDATE users SET disabled=0 WHERE id='b'`,
		"retired":        `UPDATE users SET retired=0,password_hash=(SELECT password_hash FROM users WHERE id='a') WHERE id='c'`,
		"team":           `UPDATE users SET team_only=0 WHERE id='d'`,
		"request":        `UPDATE users SET request_only=0 WHERE id='e'`,
		"settings":       `UPDATE sign_in_settings SET version=version+1`,
		"grant":          `INSERT INTO tenant_members VALUES('a','platform',NULL,'admin',1)`,
		"session":        splitAccessSession,
		"team-source":    `INSERT INTO teams(id,name) VALUES('t','Fixture'); INSERT INTO team_member_sources VALUES('t','local','d','manage')`,
		"token":          `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms) VALUES('m',randomblob(32),'Test','a','a',1)`,
		"published":      `UPDATE database_role SET preparing=0`,
	}
	for name, set := range map[string]string{
		"id":            `id='z'`,
		"name":          `username='other'`,
		"verifier":      `password_hash=(SELECT password_hash FROM users WHERE id='b')`,
		"verifier-type": `password_hash=cast(password_hash AS BLOB)`,
		"role":          `role='admin'`,
		"created":       `created_ms=created_ms+1`,
		"tenant":        `idp_tenant='` + directoryTenant + `'`,
		"subject":       `idp_subject='` + directoryOther + `'`,
		"display":       `display_name='Fixture'`,
		"display-type":  `display_name=x''`,
		"verification":  `directory_verified_ms=1`,
		"login":         `idp_login='fixture'`,
	} {
		changes[name] = `UPDATE users SET ` + set + ` WHERE id='f'`
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			migrationFixtures(t, db, change)
			fresh := splitUsersReader(t, db)
			if f.checkAll(t, from, fresh) != ErrConflict || transientChanges(t, fresh) != 0 || transientChanges(t, from) != 0 {
				t.Fatal("accepted changed accounts, platform or authority after commit")
			}
		})
	}
	platformOK(t, f.checkAll(t, from, splitUsersReader(t, openStoreImage(t, image.data))))
}

func TestCheckStagedSplitSAMLUsersFreshSource(t *testing.T) {
	t.Parallel()
	f := newSAMLLocalStage(t)
	from, writer := f.checkedSource(t), inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stageLocal(t, from, writer))
	platformOK(t, writer.Commit())
	target := splitUsersReader(t, f.target)
	platformOK(t, f.checkAll(t, splitUsersReader(t, f.source), target))
	// The external inventory stays unchanged, and the new local verifier still
	// has valid storage and shape. Only the exact comparison detects this.
	migrationFixtures(t, f.source, `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE id='f') WHERE id='a'`)
	platformOK(t, f.checkAll(t, from, target))
	fresh := splitUsersReader(t, f.source)
	if n, ok := splitSAMLLocalCount(t.Context(), fresh, len(f.want)); !ok || n != 6 {
		t.Fatal("expected a still valid local inventory")
	}
	if f.checkAll(t, fresh, target) != ErrConflict || transientChanges(t, fresh) != 0 || transientChanges(t, target) != 0 {
		t.Fatal("accepted altered source verifier on fresh readback")
	}
}
