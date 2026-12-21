package store

import "testing"

func TestCheckStagedSplitSAMLAccountsDrift(t *testing.T) {
	t.Parallel()
	f := newSAMLAccountStage(t)
	from := splitUsersReader(t, f.source)
	writer := inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stage(t, from, writer))
	platformOK(t, writer.Commit())
	image := takeSplitImage(t, inactiveFixture{}, f.target)
	changes := map[string]string{
		"extra":      splitUsersFixture,
		"missing":    `DELETE FROM users WHERE disabled=1`,
		"settings":   `UPDATE sign_in_settings SET saml_entity_id=saml_entity_id||'/'`,
		"published":  `UPDATE database_role SET preparing=0`,
		"authority":  `UPDATE secrets SET ciphertext=randomblob(45) WHERE purpose='console-key'`,
		"session":    `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) SELECT hex(randomblob(32)),id,hex(randomblob(32)),1,3,2 FROM users WHERE disabled=1`,
		"membership": `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users WHERE disabled=1`,
		"mapping":    `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'` + cellTestDirectory + `','group','` + directoryGroup + `','Fixture','admin',1)`,
		"groups":     `INSERT INTO platform_verified_groups SELECT id,'` + cellTestDirectory + `','group','` + directoryGroup + `',1 FROM users WHERE disabled=1`,
		"cache":      `INSERT INTO verified_team_groups SELECT id,'` + cellTestDirectory + `','` + directoryGroup + `' FROM users WHERE disabled=1`,
	}
	for name, set := range map[string]string{
		"id":            `id='usr_'||lower(hex(randomblob(12)))`,
		"username":      `username=upper(username)`,
		"password":      `password_hash=x''`,
		"role":          `role='admin',request_only=0`,
		"disabled":      `disabled=0`,
		"created":       `created_ms=created_ms+1`,
		"tenant":        `idp_tenant='` + directoryOther + `'`,
		"subject":       `idp_subject='` + directoryOther + `'`,
		"display":       `display_name='Fixture'`,
		"verification":  `directory_verified_ms=1`,
		"login":         `idp_login='Fixture'`,
		"team":          `team_only=1`,
		"request":       `request_only=0`,
		"retired":       `retired=1`,
		"subject-blob":  `idp_subject=cast(idp_subject AS BLOB)`,
		"name-blob":     `username=cast(username AS BLOB)`,
		"disabled-type": `disabled=cast('1' AS BLOB)`,
	} {
		changes[name] = `PRAGMA ignore_check_constraints=ON; UPDATE users SET ` + set + ` WHERE disabled=1; PRAGMA ignore_check_constraints=OFF`
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			migrationFixtures(t, db, change)
			fresh := splitUsersReader(t, db)
			if f.check(t, from, fresh) != ErrConflict || transientChanges(t, fresh) != 0 || transientChanges(t, from) != 0 {
				t.Fatal("accepted committed drift or changed a reader")
			}
		})
	}
	platformOK(t, f.check(t, from, splitUsersReader(t, openStoreImage(t, image.data))))
}

func TestStageSplitSAMLAccountsSource(t *testing.T) {
	t.Parallel()
	f := newSAMLAccountStage(t)
	image := takeSplitImage(t, inactiveFixture{}, f.source)
	from := splitUsersReader(t, openStoreImage(t, image.data))
	writer := inventoryTx(t, f.writerDB(t).SQL())
	for name, change := range map[string]string{
		"enabled":   `UPDATE users SET disabled=0 WHERE idp_subject<>''`,
		"disabled":  `UPDATE users SET disabled=1 WHERE idp_subject<>''`,
		"identity":  `UPDATE users SET username=upper(username) WHERE idp_subject<>'' AND disabled=1`,
		"mixed":     clearLDAPFixture,
		"index":     `DROP INDEX users_identity`,
		"settings":  `UPDATE sign_in_settings SET version=version+1`,
		"no-admin":  `UPDATE users SET disabled=1 WHERE role='admin'`,
		"different": `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
	} {
		t.Run(name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			migrationFixtures(t, db, change)
			other := splitUsersReader(t, db)
			if f.stage(t, other, writer) != ErrConflict || transientChanges(t, writer) != 0 || transientChanges(t, other) != 0 {
				t.Fatal("accepted a changed source or wrote before refusal")
			}
		})
	}
	platformOK(t, f.stage(t, from, writer))
	platformOK(t, writer.Commit())
	target := splitUsersReader(t, f.target)
	platformOK(t, f.check(t, from, target))
	for name, change := range map[string]string{
		"created": `UPDATE users SET created_ms=created_ms+1 WHERE disabled=1 AND idp_subject<>''`,
		"state":   `UPDATE users SET disabled=0 WHERE idp_subject<>''`,
		"policy":  `UPDATE access_policy SET grants_disabled=0`,
	} {
		t.Run("read/"+name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			pinned := splitUsersReader(t, db)
			platformOK(t, f.check(t, pinned, target))
			migrationFixtures(t, db, change)
			// A pinned snapshot still agrees. Only a new source sees drift.
			platformOK(t, f.check(t, pinned, target))
			if f.check(t, splitUsersReader(t, db), target) != ErrConflict {
				t.Fatal("accepted changed source on fresh readback")
			}
		})
	}
}
