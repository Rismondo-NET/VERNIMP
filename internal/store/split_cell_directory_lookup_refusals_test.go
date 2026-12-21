package store

import "testing"

// The missing subject deliberately coincides with a group mapped in this cell.
// A group principal is not a user projection.
func missingCellIdentity(b SplitCellDirectoryBinding) SplitCellDirectoryBinding {
	b.UserID, b.IDPSubject, b.UserRole = NewID("usr"), directoryGroup, ""
	return b
}

func TestLookupSplitCellDirectoryReferences(t *testing.T) {
	const peer = `(SELECT id FROM users WHERE username='fixture:second')`
	const token = `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,revoked_ms)
		VALUES('m',randomblob(32),'Fixture',`
	const request = `INSERT INTO certificate_requests(id,team_id,kind,state,environment,production,input,created_ms,updated_ms,requester_id,reviewer_id)
		VALUES('r','read','new_certificate','submitted','staging',0,'{}',1,1,`
	const approval = `INSERT INTO approvals(id,kind,state,created_ms,expires_ms,created_by,objects,revoked_by,used_by)
		VALUES('a','standing','revoked',1,9,`
	const ca = `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('ca','Fixture','','staging',1,'vernimp');`
	for _, tc := range []struct {
		name, setup, insert string
		userFK              bool
	}{
		{"cache", "", `INSERT INTO verified_team_groups VALUES(?1,'entra','extra')`, true},
		{"owner", "", token + `?1,` + peer + `,1,NULL)`, true},
		{"creator-revoked", "", token + peer + `,?1,1,2)`, true},
		{"requester", "", request + `?1,NULL)`, true},
		{"reviewer", "", request + peer + `,?1)`, true},
		{"clearance", `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
			VALUES('notice','fixture','c','fixture','open','fixture',1,1)`, `INSERT INTO alert_clearances VALUES(?1,'notice',hex(randomblob(32)))`, true},
		{"session", "", `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
			VALUES(hex(randomblob(32)),?1,hex(randomblob(32)),1,2,1)`, true},
		{"member", "", `INSERT INTO tenant_members(user_id,target,role,created_ms) VALUES(?1,'platform','admin',1)`, true},
		{"snapshot", "", `INSERT INTO platform_verified_groups VALUES(?1,'ldap','group','cn=fixture',1)`, true},
		{"other-fk", `CREATE TABLE extra(u TEXT REFERENCES users(id))`, `INSERT INTO extra VALUES(?1)`, true},
		{"team", "", `INSERT INTO team_member_sources VALUES('manage','local',?1,'read')`, false},
		{"team-blob", "", `INSERT INTO team_member_sources VALUES('manage','local',cast(?1 AS BLOB),'read')`, false},
		{"flow", splitAccessFlow, `UPDATE sign_in_flows SET user_id=?1`, false},
		{"actor", "", `INSERT INTO idempotent_answers(actor,route,key,request_hash,status,response,created_ms) VALUES(?1,'r','k','',200,'{}',1)`, false},
		{"guide", "", `UPDATE setup_guide SET updated_by=?1`, false},
		{"notice", `INSERT INTO notification_channels(id,name,kind,settings) VALUES('n','Fixture','fixture','{}')`,
			`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
			VALUES('o','n','Fixture','event','e','{}',?1,'cancelled',1,2)`, false},
		{"device", `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
			VALUES('w','fixture.invalid','fixture.invalid','lab','fixture','active',1,x'01')`,
			`INSERT INTO device_requests(id,host_id,destination,created_ms,decision,decided_ms,decided_by) VALUES('d','w','auto',1,'decline',2,?1)`, false},
		{"profile", ca + `INSERT INTO issuing_ca_profiles VALUES('ca','root','{}')`,
			`INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('ap','Fixture','ca','staging','{}',?1)`, false},
		{"csr", ca + `INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('c','Fixture','[]','ca','{}','staging',1)`,
			`INSERT INTO csr_enrollments(certificate_id,source,csr_der,requested_by) VALUES('c','csr',zeroblob(0),?1)`, false},
		{"original", "", approval + `?1,json_object('confirmedBy',` + peer + `),'','')`, false},
		{"confirmer", "", approval + peer + `,json_object('confirmedBy',?1),'','')`, false},
		{"revoker", "", approval + peer + `,'{}',?1,'')`, false},
		{"used", "", approval + peer + `,'[]','',?1)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding("viewer")
			db, _ := cellDirectoryFixture(t, b, false)
			db.SQL().SetMaxOpenConns(1)
			if tc.setup != "" {
				migrationFixtures(t, db, tc.setup)
			}
			b.UserRole = ""
			missing := missingCellIdentity(b)
			// A valid reference is neither a different user's projection nor a
			// reason to hide the real owner's prior role from reconciliation.
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(ctx, tc.insert, b.UserID)
			platformOK(t, err)
			checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: "viewer"})
			checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
			platformOK(t, tx.Rollback())

			// Only fixture preparation may manufacture a dangling FK.
			if tc.userFK {
				migrationFixtures(t, db, `PRAGMA foreign_keys=OFF`)
			}
			_, err = db.SQL().ExecContext(ctx, tc.insert, missing.UserID)
			platformOK(t, err)
			migrationFixtures(t, db, `PRAGMA foreign_keys=ON`)
			tx = inventoryTx(t, db.SQL())
			if !inactiveCheck(ctx, tx, `PRAGMA foreign_keys`) || inactiveCheck(ctx, tx, `SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)`) != tc.userFK {
				t.Fatal("unexpected fixture FK state")
			}
			checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{})
			if tc.userFK {
				// An orphan targeting users blocks even an unrelated absence claim.
				checkCellLookup(t, tx, missingCellIdentity(b), SplitCellDirectoryProjection{})
			}
		})
	}
}

func TestLookupSplitCellDirectoryTestSubject(t *testing.T) {
	b := cellDirectoryBinding("viewer")
	db, _ := cellDirectoryFixture(t, b, false)
	missing := missingCellIdentity(b)
	tx := inventoryTx(t, db.SQL())
	_, err := tx.ExecContext(t.Context(), `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,tested_subject)
		VALUES(1,1,?,'','all',1,?)`, directoryOther, missing.IDPSubject)
	platformOK(t, err)
	checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
	_, err = tx.ExecContext(t.Context(), `UPDATE sign_in_settings SET tenant_id=?`, missing.IDPTenant)
	platformOK(t, err)
	checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{})
}

func TestLookupSplitCellDirectoryAbsentDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"wrong-role":         `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing":          `UPDATE database_role SET preparing=1`,
		"missing-instance":   `DELETE FROM instance`,
		"duplicate-instance": `INSERT INTO instance VALUES(2,'other',2)`,
		"cache-trigger":      `CREATE TRIGGER inert AFTER INSERT ON verified_team_groups BEGIN SELECT 1; END`,
		"json-shadow":        `CREATE TABLE json_each(key,type,atom)`,
		"missing-reference":  `DROP TABLE idempotent_answers`,
		"reference-view": `ALTER TABLE idempotent_answers RENAME TO old_answers;
			CREATE VIEW idempotent_answers AS SELECT * FROM old_answers WHERE 0`,
		"team-source-blob": `INSERT INTO team_member_sources VALUES('read',cast('local' AS BLOB),'usr_aaaaaaaaaaaaaaaaaaaaaaaa','read')`,
		"id-blob":          `UPDATE users SET id=cast('usr_aaaaaaaaaaaaaaaaaaaaaaaa' AS BLOB) WHERE username='fixture:first'`,
		"pair-blob":        `UPDATE users SET idp_subject=cast('` + directoryGroup + `' AS BLOB) WHERE username='fixture:first'`,
	} {
		t.Run(name, func(t *testing.T) {
			b := cellDirectoryBinding("viewer")
			db, _ := cellDirectoryFixture(t, b, false)
			missing := missingCellIdentity(b)
			missing.UserID = "usr_aaaaaaaaaaaaaaaaaaaaaaaa"
			tx := inventoryTx(t, db.SQL())
			// Leave no cache FK that could mask a malformed identity key.
			platformOK(t, ReplaceVerifiedTeamGroups(t.Context(), tx, b.UserID, b.Source, nil))
			checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
			_, err := tx.ExecContext(t.Context(), `PRAGMA ignore_check_constraints=ON; `+setup+`; PRAGMA ignore_check_constraints=OFF`)
			platformOK(t, err)
			if inactiveCheck(t.Context(), tx, `PRAGMA ignore_check_constraints`) {
				t.Fatal("fixture checks still disabled")
			}
			checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{})
		})
	}
}

func TestLookupSplitCellDirectoryConfirmations(t *testing.T) {
	b := cellDirectoryBinding("viewer")
	db, _ := cellDirectoryFixture(t, b, false)
	missing := missingCellIdentity(b)
	for name, objects := range map[string]any{
		"duplicate": `{"confirmedBy":"one","confirmedBy":"two"}`,
		"alias":     `{"ConfirmedBy":"other"}`,
		"number":    `{"confirmedBy":3}`,
		"null":      `{"confirmedBy":null}`,
		"broken":    `{`,
		"blob":      []byte(`{}`),
		"nul":       "{}\x00",
		"escaped":   `{"confirmedBy":"\u0075` + missing.UserID[1:] + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects)
				VALUES('a','standing','active',?,1,9,?)`, b.UserID, objects)
			platformOK(t, err)
			checkCellLookup(t, tx, missing, SplitCellDirectoryProjection{})
		})
	}
}
