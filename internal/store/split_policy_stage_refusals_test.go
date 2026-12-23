package store

import (
	"context"
	"database/sql"
	"testing"
)

func refusePolicyStage(t *testing.T, from, to *sql.Tx, id string) {
	t.Helper()
	left, right := transientChanges(t, from), transientChanges(t, to)
	if StageSplitAccessPolicy(t.Context(), from, to, id) != ErrConflict ||
		transientChanges(t, from) != left || transientChanges(t, to) != right {
		t.Fatal("expected policy refusal without changes")
	}
}

func TestStageSplitAccessPolicyTargetDrift(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]string{
		"revision":       `UPDATE access_policy SET revision=2`,
		"requests":       `UPDATE access_policy SET requests_disabled=1`,
		"grants":         `UPDATE access_policy SET grants_disabled=1`,
		"adoption":       `UPDATE access_policy SET adoption_disabled=1`,
		"unassigned":     `UPDATE access_policy SET unassigned_disabled=1`,
		"windows":        `UPDATE access_policy SET windows_destinations_disabled=1`,
		"same-as-source": `UPDATE access_policy SET revision=5,requests_disabled=1`,
		"missing":        `DELETE FROM access_policy`,
		"duplicate":      `PRAGMA ignore_check_constraints=ON; INSERT INTO access_policy(singleton) VALUES(2); PRAGMA ignore_check_constraints=OFF`,
		"column":         `ALTER TABLE access_policy ADD COLUMN extra_disabled INTEGER DEFAULT 0`,
		"storage":        `PRAGMA ignore_check_constraints=ON; UPDATE access_policy SET grants_disabled=x'30'; PRAGMA ignore_check_constraints=OFF`,
		"checks":         `PRAGMA ignore_check_constraints=ON`,
		"temp":           `CREATE TEMP VIEW access_policy AS SELECT * FROM main.access_policy`,
		"temp-trigger":   `CREATE TEMP TRIGGER unexpected AFTER UPDATE ON main.access_policy BEGIN SELECT 1; END`,
		"inert-trigger":  `CREATE TRIGGER unexpected BEFORE UPDATE ON access_policy BEGIN SELECT 1; END`,
		"trigger":        `CREATE TRIGGER unexpected AFTER UPDATE ON access_policy BEGIN UPDATE platform_updates SET daily=0; END`,
		"incoming-fk":    `ALTER TABLE tenant_routes ADD COLUMN unexpected INTEGER REFERENCES access_policy(singleton)`,
		"outgoing-fk": `DROP TABLE access_policy; CREATE TABLE access_policy(
			singleton INTEGER PRIMARY KEY REFERENCES database_role(singleton),revision INTEGER,requests_disabled INTEGER,
			grants_disabled INTEGER,adoption_disabled INTEGER,unassigned_disabled INTEGER,windows_destinations_disabled INTEGER);
			INSERT INTO access_policy VALUES(1,1,0,0,0,0,0)`,
		"active":           `UPDATE database_role SET preparing=0`,
		"combined":         `UPDATE database_role SET role='combined',preparing=0`,
		"link":             `PRAGMA ignore_check_constraints=ON; UPDATE database_role SET tenant_id=''; PRAGMA ignore_check_constraints=OFF`,
		"other-instance":   `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"missing-instance": `DELETE FROM instance`,
		"updater":          `UPDATE platform_updates SET daily=1-daily`,
		"audit":            splitUpdateAudit + `(1,'system','platform.preparing','instance','fixture','ok','{}','','fixture')`,
		"registry": `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			VALUES('` + projectTenant + `','Default',1,'active',1,104,5,5)`,
		"approval":        `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('other','standing','active','fixture',1,9)`,
		"bootstrap":       `INSERT INTO bootstrap VALUES(1,lower(hex(randomblob(32))),10,2)`,
		"session":         splitUsersFixture + `;` + splitAccessSession,
		"flow":            splitAccessFlow,
		"directory":       clearDirectoryFixture,
		"ldap":            clearLDAPFixture,
		"cached-response": projectAnswer,
		"group":           `INSERT INTO windows_destination_groups VALUES('g','Fixture','host')`,
	} {
		t.Run(name, func(t *testing.T) {
			source, target, id := splitPolicyPair(t)
			setPolicyFixture(t, source, AccessPolicy{Revision: 5, RequestsDisabled: true})
			from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
			platformOK(t, StageSplitUpdates(t.Context(), from, writer))
			_, err := writer.ExecContext(t.Context(), setup)
			platformOK(t, err)
			refusePolicyStage(t, from, writer, id)
		})
	}
}

func TestStageSplitAccessPolicySourceDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"wrong-role":     `UPDATE database_role SET role='platform',preparing=1`,
		"other-instance": `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"revision":       `UPDATE access_policy SET revision=1.5`,
		"flag":           `PRAGMA ignore_check_constraints=ON; UPDATE access_policy SET unassigned_disabled=2; PRAGMA ignore_check_constraints=OFF`,
		"pending-update": splitUpdateAudit + `(8,'test','update.check_intent','system','platform_updates','ok','{}','','fixture')`,
	} {
		t.Run(name, func(t *testing.T) {
			source, target, id := splitPolicyPair(t)
			migrationFixtures(t, source, splitUpdateCheck)
			setPolicyFixture(t, source, AccessPolicy{Revision: 5, RequestsDisabled: true})
			from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
			platformOK(t, StageSplitUpdates(t.Context(), from, writer))
			migrationFixtures(t, source, setup)
			refusePolicyStage(t, splitUsersReader(t, source), writer, id)
			checkStagedPolicyRow(t, writer, AccessPolicy{Revision: 1})
		})
	}
}

func TestStageSplitAccessPolicyInputs(t *testing.T) {
	ctx := t.Context()
	source, target, id := splitPolicyPair(t)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	platformOK(t, StageSplitUpdates(ctx, from, writer))
	platformOK(t, writer.Commit())
	reader := splitUsersReader(t, target)
	checkPolicyPair(t, from, reader, id, nil)
	refusePolicyStage(t, from, reader, id)
	refusePolicyStage(t, from, from, id)
	live := inventoryTx(t, target.SQL())
	refusePolicyStage(t, inventoryTx(t, source.SQL()), live, id)
	refusePolicyStage(t, from, live, NewID("inst"))
	refusePolicyStage(t, from, live, "")
	ended := splitUsersReader(t, source)
	platformOK(t, ended.Rollback())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	before := transientChanges(t, live)
	if StageSplitAccessPolicy(nil, from, live, id) != ErrConflict || StageSplitAccessPolicy(canceled, from, live, id) != ErrConflict ||
		StageSplitAccessPolicy(ctx, nil, live, id) != ErrConflict || StageSplitAccessPolicy(ctx, from, nil, id) != ErrConflict ||
		StageSplitAccessPolicy(ctx, ended, live, id) != ErrConflict || StageSplitAccessPolicy(ctx, from, writer, id) != ErrConflict ||
		transientChanges(t, live) != before {
		t.Fatal("expected live transactions and context")
	}
	platformOK(t, live.Rollback())
	conn, err := target.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	noFK, err := conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer noFK.Rollback()
	refusePolicyStage(t, from, noFK, id)
	platformOK(t, noFK.Rollback())
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	platformOK(t, err)
}

func TestStageSplitAccessPolicyWriteFailure(t *testing.T) {
	ctx := t.Context()
	source, target, id := splitPolicyPair(t)
	setPolicyFixture(t, source, AccessPolicy{Revision: 3, AdoptionDisabled: true})
	migrationFixtures(t, source, `UPDATE platform_updates SET daily=0`)
	// The extra constraint in this disposable table accepts the seed but
	// rejects the UPDATE. The caller must also roll back the previous step.
	migrationFixtures(t, target, `DROP TABLE access_policy; CREATE TABLE access_policy(
		singleton INTEGER PRIMARY KEY,revision INTEGER CHECK(revision=1),requests_disabled INTEGER,
		grants_disabled INTEGER,adoption_disabled INTEGER,unassigned_disabled INTEGER,windows_destinations_disabled INTEGER);
		INSERT INTO access_policy VALUES(1,1,0,0,0,0,0)`)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	platformOK(t, StageSplitUpdates(ctx, from, writer))
	checkStagedPolicyRow(t, writer, AccessPolicy{Revision: 1})
	refusePolicyStage(t, from, writer, id)
	checkStagedPolicyRow(t, writer, AccessPolicy{Revision: 1})
	platformOK(t, writer.Rollback())
	fresh := splitUsersReader(t, target)
	checkStagedPolicyRow(t, fresh, AccessPolicy{Revision: 1})
	if state, ok := splitUpdatesTarget(ctx, fresh); !ok || state.daily != 1 {
		t.Fatal("prior staging survived caller rollback")
	}
}

func TestStageSplitAccessPolicyAfterPreparation(t *testing.T) {
	f := newInactiveFixture(t)
	checkPolicyPair(t, f.source, f.platform, f.installation, nil)
	refusePolicyStage(t, f.source, inventoryTx(t, f.staged.SQL()), f.installation)
}
