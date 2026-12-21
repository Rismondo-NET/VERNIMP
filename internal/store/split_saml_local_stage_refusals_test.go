package store

import (
	"context"
	"testing"
)

func TestStageSplitSAMLLocalUsersSource(t *testing.T) {
	t.Parallel()
	f := newSAMLLocalStage(t)
	image := takeSplitImage(t, inactiveFixture{}, f.source)
	writer := inventoryTx(t, f.writerDB(t).SQL())
	prior := splitUsersReader(t, f.target)
	// Each fault affects the last local row, after a valid admin. All pass
	// the external-only check; none may write even the valid local prefix.
	for name, set := range map[string]string{
		"bad-name":       `username='not local'`,
		"long-name":      `username=lower(hex(randomblob(33)))`,
		"name-storage":   `username=cast(username AS BLOB)`,
		"display-nul":    `display_name=char(0)`,
		"display-type":   `display_name=x''`,
		"created":        `created_ms=1.5`,
		"verifier-short": `password_hash=substr(password_hash,1,length(password_hash)-1)`,
		"verifier-body":  `password_hash=substr(password_hash,1,length(password_hash)-1)||'!'`,
		"verifier-nul":   `password_hash=password_hash||char(0)`,
	} {
		t.Run(name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			migrationFixtures(t, db, `UPDATE users SET `+set+` WHERE id='f'`)
			from := splitUsersReader(t, db)
			platformOK(t, f.check(t, from, prior))
			if f.stageLocal(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 || transientChanges(t, from) != 0 {
				t.Fatal("invalid local set accepted or partial write")
			}
		})
	}
	for name, change := range map[string]string{
		"recovery":   `UPDATE users SET disabled=1 WHERE id='a'`,
		"flags":      `UPDATE users SET request_only=1 WHERE id='d'`,
		"retirement": `UPDATE users SET password_hash='inert' WHERE id='c'`,
		"partial":    `UPDATE users SET idp_login='fixture' WHERE id='f'`,
		"verified":   `UPDATE users SET directory_verified_ms=1 WHERE id='e'`,
		"external":   `UPDATE users SET disabled=0 WHERE idp_subject<>''`,
		"issuer":     `UPDATE sign_in_settings SET saml_entity_id=saml_entity_id||'/'`,
		"other-file": `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"authority":  `UPDATE secrets SET ciphertext=randomblob(45) WHERE purpose='console-key'`,
	} {
		t.Run(name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			migrationFixtures(t, db, `PRAGMA ignore_check_constraints=ON; `+change+`; PRAGMA ignore_check_constraints=OFF`)
			from := splitUsersReader(t, db)
			if f.stageLocal(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 || transientChanges(t, from) != 0 {
				t.Fatal("accepted changed source or wrote before refusal")
			}
		})
	}
	f.source = openStoreImage(t, image.data)
	platformOK(t, f.stageLocal(t, f.checkedSource(t), writer))
}

func TestStageSplitSAMLLocalUsersTarget(t *testing.T) {
	t.Parallel()
	f := newSAMLLocalStage(t)
	from := f.checkedSource(t)
	image := takeSplitImage(t, inactiveFixture{}, f.target)
	for name, change := range map[string]string{
		"local":       splitUsersFixture,
		"extra":       `INSERT INTO users(id,username,password_hash,role,disabled,retired,created_ms) VALUES('z','extra','','viewer',1,1,1)`,
		"missing":     `DELETE FROM users WHERE disabled=1`,
		"replaced":    `UPDATE users SET id='a' WHERE disabled=1`,
		"verified":    `UPDATE users SET directory_verified_ms=1 WHERE disabled=1`,
		"enabled":     `UPDATE users SET disabled=0`,
		"placeholder": `UPDATE users SET request_only=0 WHERE disabled=1`,
		"settings":    `UPDATE sign_in_settings SET version=version+1`,
		"published":   `UPDATE database_role SET preparing=0`,
		"trigger":     `CREATE TRIGGER extra AFTER INSERT ON users BEGIN SELECT 1; END`,
		"binding":     `UPDATE setup_guide SET updated_by='a'`,
		"platform":    `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users WHERE disabled=1`,
		"session":     `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) SELECT hex(randomblob(32)),id,hex(randomblob(32)),1,3,2 FROM users WHERE disabled=1`,
		"claims":      `INSERT INTO platform_verified_groups SELECT id,'` + cellTestDirectory + `','group','` + directoryGroup + `',1 FROM users WHERE disabled=1`,
	} {
		t.Run(name, func(t *testing.T) {
			v := f
			v.target = openStoreImage(t, image.data)
			migrationFixtures(t, v.target, change)
			writer := inventoryTx(t, v.writerDB(t).SQL())
			if v.stageLocal(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 {
				t.Fatal("accepted changed platform after previous successful check")
			}
		})
	}
	f.target = openStoreImage(t, image.data)
	platformOK(t, f.stageLocal(t, from, inventoryTx(t, f.writerDB(t).SQL())))
}

func TestStageSplitSAMLLocalUsersInputs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newSAMLLocalStage(t)
	from, writer := f.checkedSource(t), inventoryTx(t, f.writerDB(t).SQL())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	other := f
	other.want = f.want[:len(f.want)-1]
	if f.stageLocal(t, nil, writer) != ErrConflict || f.stageLocal(t, from, nil) != ErrConflict ||
		f.stageLocal(t, from, from) != ErrConflict || f.stageLocal(t, from, splitUsersReader(t, f.target)) != ErrConflict ||
		StageSplitSAMLLocalUsers(canceled, from, writer, f.id, cellTestDirectory, f.settings, f.want) != ErrConflict ||
		other.stageLocal(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 {
		t.Fatal("accepted invalid input or partial list")
	}
	platformOK(t, f.stageLocal(t, from, writer))
	platformOK(t, writer.Commit())
	fresh := splitUsersReader(t, f.target)
	if other.checkAll(t, from, fresh) != ErrConflict || f.checkAll(t, from, writer) != ErrConflict ||
		CheckStagedSplitSAMLUsers(nil, from, fresh, f.id, cellTestDirectory, f.settings, f.want) != ErrConflict {
		t.Fatal("accepted invalid total check inputs")
	}
	platformOK(t, f.checkAll(t, from, fresh))
}
