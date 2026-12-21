package store

import (
	"context"
	"database/sql"
	"slices"
	"testing"
)

func TestCheckSplitSAMLAccessDrift(t *testing.T) {
	t.Parallel()
	f := preparedSAMLAccess(t)
	from := splitUsersReader(t, f.source)
	image := takeSplitImage(t, inactiveFixture{}, f.target)
	const app = ` WHERE kind='app_role' AND role='admin'`
	const group = ` WHERE kind='group' AND role='admin'`
	const root = ` WHERE target='platform'`
	changes := map[string]string{
		"lost-platform":      `DELETE FROM tenant_members` + root,
		"other-admin":        `UPDATE tenant_members SET user_id='a'` + root,
		"disabled-admin":     `UPDATE tenant_members SET user_id='` + samlLockedAdmin + `'` + root,
		"extra-admin":        `INSERT INTO tenant_members VALUES('a','platform',NULL,'admin',20)`,
		"external-admin":     `UPDATE tenant_members SET user_id='` + f.want[0].UserID + `'` + root,
		"platform-companion": `UPDATE tenant_members SET tenant_id='` + projectTenant + `'` + root,
		"platform-role":      `UPDATE tenant_members SET role='viewer'` + root,
		"platform-time":      `UPDATE tenant_members SET created_ms=19` + root,
		"tenant-companion":   `UPDATE tenant_members SET tenant_id=NULL WHERE user_id='a'`,
		"tenant-target":      `UPDATE tenant_members SET target='other' WHERE user_id='b'`,
		"missing-disabled":   `DELETE FROM tenant_members WHERE user_id='b'`,
		"missing-admin":      `DELETE FROM tenant_members WHERE user_id='a'`,
		"retired":            `UPDATE tenant_members SET user_id='c' WHERE user_id='a'`,
		"external":           `UPDATE tenant_members SET user_id='` + f.want[0].UserID + `' WHERE user_id='a'`,
		"external-locked":    `INSERT INTO tenant_members SELECT id,'` + projectTenant + `','` + projectTenant + `','requester',20 FROM users WHERE idp_subject<>'' AND disabled=1`,
		"swapped":            `UPDATE tenant_members SET role=CASE user_id WHEN 'd' THEN 'requester' ELSE 'scoped' END WHERE user_id IN ('d','e')`,
		"member-type":        `UPDATE tenant_members SET role=cast(role AS BLOB) WHERE user_id='e'`,
		"member-time":        `UPDATE tenant_members SET created_ms=21 WHERE user_id='e'`,
		"lost-app":           `DELETE FROM tenant_role_mappings` + app,
		"app-role":           `UPDATE tenant_role_mappings SET role='viewer'` + app,
		"app-value":          `UPDATE tenant_role_mappings SET value=lower(value)` + app,
		"app-display":        `UPDATE tenant_role_mappings SET display_name='changed'` + app,
		"app-kind":           `UPDATE tenant_role_mappings SET kind='group'` + app,
		"app-platform":       `UPDATE tenant_role_mappings SET target='platform',tenant_id=NULL` + app,
		"lost-group":         `DELETE FROM tenant_role_mappings` + group,
		"group-platform":     `UPDATE tenant_role_mappings SET target='platform',tenant_id=NULL` + group,
		"extra-platform":     `INSERT INTO tenant_role_mappings SELECT 'platform',NULL,source,kind,value,display_name,role,created_ms FROM tenant_role_mappings` + group,
		"group-source":       `UPDATE tenant_role_mappings SET source='ldap'` + group,
		"group-kind":         `UPDATE tenant_role_mappings SET kind='app_role'` + group,
		"group-value":        `UPDATE tenant_role_mappings SET value='` + directoryTenant + `'` + group,
		"group-label":        `UPDATE tenant_role_mappings SET display_name=lower(display_name)` + group,
		"group-label-blob":   `UPDATE tenant_role_mappings SET display_name=cast(display_name AS BLOB)` + group,
		"group-role":         `UPDATE tenant_role_mappings SET role='operator'` + group,
		"group-companion":    `UPDATE tenant_role_mappings SET tenant_id=NULL` + group,
		"group-target":       `UPDATE tenant_role_mappings SET target='other'` + group,
		"group-time":         `UPDATE tenant_role_mappings SET created_ms=19` + group,
		"mapping-layout":     `ALTER TABLE tenant_role_mappings ADD COLUMN extra INTEGER`,
		"member-layout":      `ALTER TABLE tenant_members ADD COLUMN extra INTEGER`,
		"tenant-default":     `UPDATE tenants SET is_default=0`,
		"tenant-state":       `UPDATE tenants SET state='suspended'`,
		"tenant-generation":  `UPDATE tenants SET generation=2`,
		"tenant-time":        `UPDATE tenants SET state_ms=21`,
		"tenant-version":     `UPDATE tenants SET schema_version=schema_version-1`,
		"tenant-retention":   `UPDATE tenants SET backup_retention_days=7`,
		"tenant-extra":       `INSERT INTO tenants SELECT 'extra','Other',0,state,generation,schema_version,created_ms,state_ms,NULL FROM tenants`,
		"key":                `UPDATE tenant_keys SET version=2`,
		"audit-suffix":       `INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(22,'fixture','fixture','ok','','fixture')`,
		"identity":           `UPDATE users SET username='other' WHERE id='f'`,
		"verifier":           `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE id='b') WHERE id='a'`,
		"disabled":           `UPDATE users SET disabled=0 WHERE id='b'`,
		"flags-and-role":     `UPDATE users SET request_only=0 WHERE id='e'; UPDATE tenant_members SET role='viewer' WHERE user_id='e'`,
		"missing-user":       `DELETE FROM users WHERE id='c'`,
		"extra-user":         `INSERT INTO users(id,username,password_hash,role,disabled,retired,created_ms) VALUES('z','extra','','viewer',1,1,1)`,
		"external-state":     `UPDATE users SET disabled=0 WHERE idp_subject<>''`,
		"external-role":      `UPDATE users SET role='admin',request_only=0 WHERE idp_subject<>''`,
		"external-time":      `UPDATE users SET created_ms=99 WHERE idp_subject<>''`,
		"external-login":     `UPDATE users SET idp_login='fixture' WHERE idp_subject<>''`,
		"external-fact":      `UPDATE users SET directory_verified_ms=1 WHERE idp_subject<>''`,
		"platform-fact":      `INSERT INTO platform_verified_groups SELECT id,'` + cellTestDirectory + `','group','` + directoryGroup + `',1 FROM users WHERE idp_subject<>''`,
		"team-fact":          `INSERT INTO verified_team_groups SELECT id,'` + cellTestDirectory + `','` + directoryGroup + `' FROM users WHERE idp_subject<>''`,
		"team":               `INSERT INTO teams(id,name) VALUES('t','Fixture'); INSERT INTO team_member_sources VALUES('t','local','d','manage')`,
		"session":            splitAccessSession,
		"flow":               splitAccessFlow,
		"token":              `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms) VALUES('m',randomblob(32),'Test','a','a',1)`,
		"settings":           `UPDATE sign_in_settings SET version=version+1`,
		"policy":             `UPDATE access_policy SET grants_disabled=0`,
		"updates":            `UPDATE platform_updates SET daily=1`,
		"authority":          `UPDATE secrets SET ciphertext=randomblob(45) WHERE purpose='console-key'`,
		"published":          `UPDATE database_role SET preparing=0`,
		"installation":       `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"unplanned":          `CREATE TABLE extra(x)`,
		"shadow":             `DROP TABLE backup_sets; CREATE VIEW backup_sets AS SELECT 1 WHERE 0`,
		"trigger":            `CREATE TRIGGER extra AFTER INSERT ON tenant_members BEGIN SELECT 1; END`,
		"pair-index":         `DROP INDEX users_identity`,
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			db := openStoreImage(t, image.data)
			migrationFixtures(t, db, `PRAGMA ignore_check_constraints=ON; `+change+`; PRAGMA ignore_check_constraints=OFF`)
			to := splitUsersReader(t, db)
			if f.checkAccess(t, from, to) != ErrConflict || transientChanges(t, from) != 0 || transientChanges(t, to) != 0 {
				t.Fatal("accepted changed projection or changed a reader")
			}
		})
	}
	platformOK(t, f.checkAccess(t, from, splitUsersReader(t, openStoreImage(t, image.data))))
}

func TestCheckSplitSAMLAccessInputs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := preparedSAMLAccess(t)
	from, to := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	refuse := func(ctx context.Context, src, dst *sql.Tx, directory, tenant, actor string) {
		t.Helper()
		if CheckSplitSAMLAccess(ctx, src, dst, f.id, directory, f.settings, f.want, tenant, actor) != ErrConflict {
			t.Fatal("expected neutral refusal")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(nil, from, to, cellTestDirectory, projectTenant, splitAdminOther)
	refuse(canceled, from, to, cellTestDirectory, projectTenant, splitAdminOther)
	refuse(ctx, from, to, "other", projectTenant, splitAdminOther)
	for _, tenant := range []string{"", PlatformTarget, NewID("tenant")} {
		refuse(ctx, from, to, cellTestDirectory, tenant, splitAdminOther)
	}
	for _, actor := range []string{"", "a", NewID("usr"), samlLockedAdmin, f.want[0].UserID} {
		refuse(ctx, from, to, cellTestDirectory, projectTenant, actor)
	}
	for _, pair := range [][2]*sql.Tx{{nil, to}, {from, nil}, {from, from}, {to, from}, {inventoryTx(t, f.source.SQL()), to}, {from, inventoryTx(t, f.target.SQL())}} {
		refuse(ctx, pair[0], pair[1], cellTestDirectory, projectTenant, splitAdminOther)
	}
	for _, tx := range []*sql.Tx{from, to} {
		for _, pragma := range []string{"read_uncommitted", "defer_foreign_keys", "ignore_check_constraints"} {
			_, err := tx.ExecContext(ctx, `PRAGMA `+pragma+`=ON`)
			platformOK(t, err)
			refuse(ctx, from, to, cellTestDirectory, projectTenant, splitAdminOther)
			_, err = tx.ExecContext(ctx, `PRAGMA `+pragma+`=OFF`)
			platformOK(t, err)
		}
	}
	for name, change := range map[string]func(*samlAccountStage){
		"empty":        func(v *samlAccountStage) { v.want = nil },
		"missing":      func(v *samlAccountStage) { v.want = v.want[:4] },
		"reversed":     func(v *samlAccountStage) { slices.Reverse(v.want) },
		"state":        func(v *samlAccountStage) { v.want[4].State = SplitSAMLAccountEnabled },
		"subject":      func(v *samlAccountStage) { v.want[0].IDPSubject = directoryGroup },
		"settings":     func(v *samlAccountStage) { v.settings.Roles = nil },
		"installation": func(v *samlAccountStage) { v.id = NewID("inst") },
	} {
		t.Run(name, func(t *testing.T) {
			v := f
			v.want = slices.Clone(f.want)
			change(&v)
			if v.checkAccess(t, from, to) != ErrConflict {
				t.Fatal("accepted different independent inputs")
			}
		})
	}
	platformOK(t, f.checkAccess(t, from, to))
	if transientChanges(t, from) != 0 || transientChanges(t, to) != 0 {
		t.Fatal("changed read-only snapshots")
	}
	platformOK(t, to.Rollback())
	refuse(ctx, from, to, cellTestDirectory, projectTenant, splitAdminOther)
}
