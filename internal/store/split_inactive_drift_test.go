package store

import (
	"database/sql"
	"strings"
	"testing"
)

// Each mutation starts from a passing profile, and remains caller-owned even
// after refusal. Never edit an audit event to simulate a different boundary.
func (f inactiveFixture) drift(t *testing.T, tx *sql.Tx, role DatabaseRole, cases map[string]string) {
	t.Helper()
	f.changes(t, tx, role, cases, ErrConflict)
}

// carried is the counterpart: ordinary content of an installation in use. That
// it did not change between two phases is proven by the inventory commitments
// of package splitrecovery, not by comparing it with defaults here.
func (f inactiveFixture) carried(t *testing.T, tx *sql.Tx, role DatabaseRole, cases map[string]string) {
	t.Helper()
	f.changes(t, tx, role, cases, nil)
}

func (f inactiveFixture) changes(t *testing.T, tx *sql.Tx, role DatabaseRole, cases map[string]string, want error) {
	t.Helper()
	f.check(t, tx, role, nil)
	for name, statement := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := tx.ExecContext(t.Context(), `SAVEPOINT drift`)
			platformOK(t, err)
			defer func() {
				_, err := tx.ExecContext(t.Context(), `ROLLBACK TO drift; RELEASE drift`)
				platformOK(t, err)
			}()
			_, err = tx.ExecContext(t.Context(), statement)
			platformOK(t, err)
			f.check(t, tx, role, want)
		})
	}
	f.check(t, tx, role, nil)
}

func TestCheckSplitInactiveDrift(t *testing.T) {
	t.Parallel()
	common := map[string]string{
		"missing":       `DELETE FROM access_policy`,
		"disabled":      `UPDATE users SET disabled=1`,
		"directory":     `UPDATE users SET directory_verified_ms=1`,
		"admin":         `UPDATE users SET role='operator'`,
		"session":       projectSession,
		"probe":         `UPDATE secrets SET purpose='other' WHERE object_id='kek-check'`,
		"extraEnvelope": splitAuthorityOther,
		"extraAudit":    `INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(7,'fixture','fixture','ok','','fixture')`,
		"probeID":       `UPDATE secrets SET id=NULL WHERE object_id='kek-check'`,
		"historyExtra":  `INSERT INTO schema_migrations(version,name,applied_ms) VALUES(0,'unexpected',0)`,
		"unknownTable":  `CREATE TABLE main.extra(v)`,
		"missingTable":  `DROP TABLE main.notification_alert_throttle`,
		"substitution":  `ALTER TABLE main.notification_alert_throttle RENAME TO extra`,
		"tempShadow":    `CREATE TEMP TABLE access_policy AS SELECT * FROM main.access_policy; UPDATE main.access_policy SET grants_disabled=1`,
	}
	// Settings, records and debris that an installation gathers in use.
	use := map[string]string{
		"heartbeat":      `UPDATE heartbeat_settings SET next_attempt_ms=1`,
		"heartbeatPast":  `UPDATE heartbeat_settings SET last_success_ms=0`,
		"heartbeatScope": `UPDATE heartbeat_settings SET private_addresses='[ ]'`,
		"metrics":        `UPDATE metrics_access SET token_hash=randomblob(32)`,
		"metricsHistory": `UPDATE metrics_access SET changed_ms=0`,
		"guide":          `UPDATE setup_guide SET fresh=0`,
		"guideHistory":   `UPDATE setup_guide SET updated_by=''`,
		"renewal":        `UPDATE policy SET renewal_attempts=4`,
		"cleanup":        `UPDATE policy SET cleanup_enabled=1`,
		"discovery":      `UPDATE discovery_policy SET expiring_days=15`,
		"ctRevision":     `UPDATE discovery_sources SET ct_endpoint_revision=2 WHERE id='ct_crtsh'`,
		"ctSettings":     `UPDATE discovery_sources SET settings='{}' WHERE id='ct_crtsh'`,
		"scanName":       `UPDATE discovery_sources SET name='other' WHERE id='network_scan'`,
		"sourceExtra":    `INSERT INTO discovery_sources(id,kind,name) VALUES('extra','ct_log','other')`,
		"monitor":        `UPDATE monitor_policy SET expiry_days='[30,14, 7]'`,
		"monitorType":    `UPDATE monitor_policy SET expiry_days=CAST(expiry_days AS BLOB)`,
		"mcp":            `UPDATE mcp_settings SET mcp_enabled=1`,
		"approvalMode":   `UPDATE mcp_settings SET lab_approval_required=0`,
		"rollout":        `UPDATE worker_agent_update_policy SET production_default='manual'`,
		"restore":        `UPDATE worker_agent_update_policy SET migration_restore_seq=1`,
		"discoveryScope": `UPDATE discovery_network_policy SET defaults_hash=lower(hex(randomblob(32))),allowlist='[]'`,
		"issuance":       `UPDATE issuance_settings SET selection='{}'`,
		"deviceDigest":   `UPDATE device_address_policy SET defaults_digest=lower(hex(randomblob(32)))`,
		"deviceRevision": `UPDATE device_address_policy SET revision=revision||char(0)`,
		"deviceEdit":     `UPDATE device_address_policy SET last_change='change'`,
		"deviceGrant":    `INSERT INTO device_addresses VALUES('192.0.2.1','lab','allowed')`,
		"extraUser":      `INSERT INTO users(id,username,password_hash,role,created_ms) SELECT '` + splitAdminOther + `','other',password_hash,role,1 FROM users`,
		"team":           `INSERT INTO teams(id,name) VALUES('t','Fixture'); INSERT INTO team_member_sources SELECT 't','local',id,'manage' FROM users`,
		"rule":           `INSERT INTO notification_rules(id,name,spec,since_ms) VALUES('r','Fixture','{}',1)`,
		"throttle":       `INSERT INTO notification_alert_throttle VALUES('test','fixture','test',1)`,
		"closedAlert":    `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms,closed_ms) VALUES('a','test','fixture','test','closed','',1,2,2)`,
		"halt":           `INSERT INTO production_agent_release_halts VALUES('fixture','fixture','host','update',1,0)`,
		"parked":         `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','test','j','test','s','needs_attention',0,1,1)`,
		"scan":           `INSERT INTO discovery_scan_jobs VALUES('s','test','{}',0,1,1)`,
		"watch":          `INSERT INTO discovery_ct_watches(id,source_id,domain,interval_seconds,expected_issuers,paused,revision) VALUES('w','ct_crtsh','fixture.invalid',60,'[]',0,1)`,
		"pausedEndpoint": `INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('m','m','fixture.invalid',443,'tls','',60,'[]',1,1)`,
		"certificate":    `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('c','c','','lab',1); INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('x','x','[]','c','{}','lab',1)`,
		"extraApproval":  `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('other','standing','active','fixture',1,9)`,
		"device":         `INSERT INTO device_addresses VALUES('192.0.2.0/24','production','allowed'),('2001:db8::/48','lab','removed')`,
	}
	// Copied to the platform and compared with the source where it is staged.
	moved := map[string]string{
		"access":         `UPDATE access_policy SET windows_destinations_disabled=1`,
		"accessRevision": `UPDATE access_policy SET revision=2`,
	}
	// Discarded by the flip, so only a combined installation may hold them.
	cached := map[string]string{
		"flow":   splitAccessFlow,
		"answer": projectAnswer,
	}
	original := map[string]string{
		"attemptPhase": `UPDATE split_attempts SET phase='completed',revision=4`,
		"revision":     `UPDATE split_attempts SET revision=2`,
		"installation": `UPDATE split_attempts SET installation_id='inst_'||lower(hex(randomblob(12)))`,
		"approval":     `UPDATE approvals SET used_by='other'`,
		"grant":        `UPDATE approvals SET state='active'`,
		"action":       `UPDATE approvals SET action='other'`,
		"scope":        `UPDATE approvals SET objects='[]'`,
		"scopeAdmin":   `UPDATE approvals SET objects=json_set(objects,'$[2].id','` + splitAdminOther + `')`,
		"extraField":   `UPDATE approvals SET objects=json_set(objects,'$[0].extra',1)`,
		"planDigest":   `UPDATE approvals SET objects=json_set(objects,'$[4].id','invalid')`,
		"malformed":    `UPDATE approvals SET objects='{'`,
		"actor":        `UPDATE approvals SET created_by='other'`,
		"otherHistory": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('apv_000000000000000000000001','single_use','used','fixture',1,9);
			INSERT INTO split_attempts SELECT 'split_000000000000000000000001',installation_id,'apv_000000000000000000000001',order_body,order_tag,'aborted',phase_tag,admitted_ms,changed_ms,1 FROM split_attempts`,
	}
	installation := map[string]string{
		"lostVerifier": `UPDATE users SET password_hash=''`,
		"caPair":       `UPDATE internal_ca SET key_secret_id=(SELECT key_secret_id FROM console_certificate)`,
	}
	staged := map[string]string{
		"updateHistory": `UPDATE platform_updates SET checked_ms=1,next_ms=2,check_repository='fixture/test'`,
		"policyEdit":    `UPDATE platform_updates SET policy_revision='policy_'||lower(hex(randomblob(12)))`,
		"console":       `UPDATE agent_console_address SET version=1`,
	}
	// B and Q are already separate files. Each drift writer lives only for
	// its own subtest; F still needs a private pair for the uncommitted flip.
	pair := newInactiveFixture(t)
	t.Run("B", func(t *testing.T) {
		f := pair
		tx, role := inventoryTx(t, f.db.SQL()), DatabaseRole{Role: "combined"}
		f.drift(t, tx, role, common)
		f.drift(t, tx, role, original)
		f.drift(t, tx, role, installation)
		for _, cases := range []map[string]string{use, moved, cached, staged} {
			f.carried(t, tx, role, cases)
		}
		f.carried(t, tx, role, map[string]string{
			"bootstrapActive": `UPDATE bootstrap SET used_ms=NULL`,
			"bootstrapAbsent": `DELETE FROM bootstrap`,
			"uninitialized":   `UPDATE device_address_policy SET defaults_digest='',revision=lower(hex(randomblob(16)))`,
		})
	})
	t.Run("F", func(t *testing.T) {
		f := newInactiveFixture(t)
		tx, role := inventoryTx(t, f.db.SQL()), f.tenant()
		f.flip(t, tx)
		f.drift(t, tx, role, common)
		f.drift(t, tx, role, original)
		f.drift(t, tx, role, cached)
		f.carried(t, tx, role, use)
		f.carried(t, tx, role, moved)
		f.drift(t, tx, role, map[string]string{
			"bootstrap":   projectBootstrap,
			"verifier":    `UPDATE users SET password_hash=hex(randomblob(20))`,
			"blob":        `UPDATE users SET password_hash=zeroblob(0)`,
			"link":        `UPDATE database_role SET platform_instance_id='inst_'||lower(hex(randomblob(12)))`,
			"otherCell":   `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
			"oldInstance": `UPDATE instance SET instance_id=(SELECT platform_instance_id FROM database_role)`,
			"oldSeed":     `INSERT INTO agent_console_address(singleton) VALUES(1)`,
		})
		role.TenantID = NewID("tenant")
		f.check(t, tx, role, ErrConflict)
	})
	t.Run("Q", func(t *testing.T) {
		f := pair
		tx, role := inventoryTx(t, f.staged.SQL()), DatabaseRole{Role: "platform", Preparing: true}
		for _, cases := range []map[string]string{common, use, cached, installation} {
			f.drift(t, tx, role, cases) // a new platform starts from its defaults
		}
		f.carried(t, tx, role, moved)
		f.carried(t, tx, role, staged)
		f.drift(t, tx, role, map[string]string{
			"bootstrap":  projectBootstrap,
			"activated":  `UPDATE database_role SET preparing=0`,
			"generation": `UPDATE tenants SET generation=2`,
			"suspended":  `UPDATE tenants SET state='suspended'`,
			"retention":  `UPDATE tenants SET backup_retention_days=7`,
			"key":        `UPDATE tenant_keys SET state='retained'`,
			"recovery":   `UPDATE tenant_keys SET recovery_ms=6`,
			"membership": `UPDATE tenant_members SET role='viewer' WHERE tenant_id IS NOT NULL`,
			"platform":   `DELETE FROM tenant_members WHERE target='platform'`,
			"network":    `INSERT INTO tenant_networks SELECT id,'lab','device','192.0.2.0/24',5 FROM tenants`,
			"route":      `INSERT INTO tenant_routes SELECT 'agent_host',randomblob(32),id,5 FROM tenants`,
			"claim":      `INSERT INTO device_claims SELECT randomblob(32),id,5 FROM tenants`,
			"started":    `UPDATE device_address_policy SET defaults_digest='` + strings.Repeat("a", 64) + `',revision='net_'||lower(hex(randomblob(12)))`,
		})
	})
}
