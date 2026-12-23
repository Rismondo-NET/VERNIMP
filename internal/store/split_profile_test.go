package store

import (
	"database/sql"
	"fmt"
	"math"
	"strings"
	"testing"
)

const splitSourceSession = `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
	VALUES(lower(hex(randomblob(32))),'` + splitAdminNamed + `',lower(hex(randomblob(32))),3,8,3)`

func checkSplitSource(t *testing.T, tx *sql.Tx, actor string, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitSource(t.Context(), tx, actor); got != want || transientChanges(t, tx) != before {
		t.Fatalf("source got %v, want %v without writes", got, want)
	}
}

// ordinaryHistory appends what an installation gathers in use: refused and
// failed requests, unknown actions, other actors, empty details and repeated
// sign-ins. The fixture hashes model the links; the app authenticates the
// real chain and its external anchor.
func ordinaryHistory(t *testing.T, tx *sql.Tx) string {
	t.Helper()
	prev := "fixture"
	for i, e := range []splitLoginEvent{
		{"anonymous", "session.sign_in", "user", "", "denied", "", "", 2, `{"method":"ldap","source":"192.0.2.40"}`},
		{splitAdminNamed, "session.sign_in", "user", splitAdminNamed, "ok", "", "", 2, splitLoginDetail},
		{"anonymous", "approval.refused.repeated", "", "", "denied", "", "", 3, `{"count":12}`},
		{"worker:host", "example.not_in_any_list", "host", "h", "failed", "", "", 3, `{}`},
		{splitAdminNamed, "approval.created", "approval", "apv_other", "ok", "", "", 3, `{}`},
		{splitAdminNamed, "team.create", "team", "removed", "ok", "", "", 3, `{"name":"Removed later"}`},
		{"system", "chain.repeated", "certificate", "c", "ok", "", "", 1, ``},
		{splitAdminNamed, "session.sign_in", "user", splitAdminNamed, "ok", "", "", 3, splitLoginDetail},
	} {
		e.prev, e.hash = prev, fmt.Sprintf("%064x", i+6)
		e.appendTo(t, tx)
		prev = e.hash
	}
	return prev
}

func TestCheckSplitSource(t *testing.T) {
	f := splitBootstrapOnly(t, open(t))
	tx := inventoryTx(t, f.db.SQL())
	ordinaryHistory(t, tx)
	_, err := tx.ExecContext(t.Context(), splitSourceSession)
	platformOK(t, err)
	checkSplitSource(t, tx, splitAdminNamed, nil)
	for name, statement := range map[string]string{
		// The table refuses UPDATE and DELETE, so a gap can only be appended.
		"gap":          `INSERT INTO audit_log(seq,ts_ms,actor,action,outcome,prev_hash,hash) VALUES(15,4,'fixture','fixture','ok','','fixture')`,
		"counter":      `UPDATE main.sqlite_sequence SET seq=12 WHERE name='audit_log'`,
		"disabled":     `UPDATE users SET disabled=1`,
		"operator":     `UPDATE users SET role='operator'`,
		"migration":    `INSERT INTO schema_migrations(version,name,applied_ms) VALUES(0,'unexpected',0)`,
		"table":        `CREATE TABLE main.unexpected(v)`,
		"shadow":       `CREATE TEMP TABLE users(v)`,
		"role":         `UPDATE database_role SET role='platform',preparing=1`,
		"no singleton": `DELETE FROM policy`,
		"authority":    `UPDATE internal_ca SET key_secret_id=(SELECT key_secret_id FROM console_certificate)`,
		"attempt": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('apv_'||lower(hex(randomblob(12))),'single_use','used','fixture',1,9);
			INSERT INTO split_attempts(attempt_id,installation_id,approval_id,order_body,order_tag,phase,phase_tag,admitted_ms,changed_ms,revision)
			SELECT 'split_'||lower(hex(randomblob(12))),i.instance_id,a.id,x'01',zeroblob(32),'aborted',zeroblob(32),1,1,1 FROM instance i JOIN approvals a ON a.created_by='fixture'`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tx.ExecContext(t.Context(), `SAVEPOINT source`)
			platformOK(t, err)
			defer func() {
				_, err := tx.ExecContext(t.Context(), `ROLLBACK TO source; RELEASE source`)
				platformOK(t, err)
			}()
			_, err = tx.ExecContext(t.Context(), statement)
			platformOK(t, err)
			checkSplitSource(t, tx, splitAdminNamed, ErrConflict)
		})
	}
	checkSplitSource(t, tx, splitAdminNamed, nil)
}

func TestSplitUsedInstallationPhases(t *testing.T) {
	ctx := t.Context()
	f := splitBootstrapOnly(t, open(t))
	f.staged = open(t)
	tx := inventoryTx(t, f.db.SQL())
	team := Team{ID: NewID("team"), Name: "Local", AllowedNamePatterns: []string{"*.example.test"}}
	platformOK(t, CreateTeam(ctx, tx, team))
	_, err := tx.ExecContext(ctx, `INSERT INTO team_member_sources VALUES(?,'local',?,'manage')`, team.ID, splitAdminNamed)
	platformOK(t, err)
	prev := ordinaryHistory(t, tx)
	_, err = tx.ExecContext(ctx, splitSourceSession)
	platformOK(t, err)
	platformOK(t, tx.Commit())
	reader := splitUsersReader(t, f.db)
	checkSplitSource(t, reader, splitAdminNamed, nil)
	checkSplitSource(t, reader, splitAdminOther, ErrConflict)
	platformOK(t, reader.Rollback())
	tx = inventoryTx(t, f.db.SQL())
	f.registerAdmission(t, tx)
	f.appendAdmission(t, tx, prev)
	f.checkAdmission(t, tx, ErrConflict)
	platformOK(t, DeleteUserSessions(ctx, tx, splitAdminNamed))
	f.checkAdmission(t, tx, nil)
	_, err = tx.ExecContext(ctx, `UPDATE split_attempts SET phase='staging_started',revision=3,changed_ms=5`)
	platformOK(t, err)
	f.appendBackupEvents(t, tx)
	platformOK(t, tx.Commit())
	f = stageInactiveFixture(t, f)
	f.check(t, f.platform, DatabaseRole{Role: "platform", Preparing: true}, nil)
	b := DatabaseRole{Role: "combined"}
	f.check(t, f.source, b, nil)
	tx = inventoryTx(t, f.db.SQL())
	drift := map[string]string{
		"session":  splitSourceSession,
		"disabled": "UPDATE users SET disabled=1",
		"counter":  `UPDATE main.sqlite_sequence SET seq=seq+1 WHERE name='audit_log'`,
		"gap":      `INSERT INTO audit_log(seq,ts_ms,actor,action,outcome,prev_hash,hash) VALUES(40,4,'fixture','fixture','ok','','fixture')`,
		"approval": "UPDATE approvals SET created_by='" + splitAdminOther + "'",
	}
	t.Run("B", func(t *testing.T) { f.drift(t, tx, b, drift) })
	f.flip(t, tx)
	t.Run("F", func(t *testing.T) { f.drift(t, tx, f.tenant(), drift) })
	platformOK(t, tx.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	tx = inventoryTx(t, f.staged.SQL())
	platformOK(t, finishPlatformFixture(ctx, tx, f))
	e := f.activationEvent()
	e.detail["flip_seq"] = 19
	e.appendTo(t, tx)
	platformOK(t, tx.Commit())
	p := splitUsersReader(t, f.staged)
	check := func(seq int64, hash string, want error) {
		t.Helper()
		if CheckSplitActiveAtFlip(ctx, p, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed, seq, hash) != want {
			t.Fatal("platform ignored independent F pin")
		}
	}
	pin := strings.Repeat("b", 64)
	check(19, pin, nil)
	check(19, "", ErrConflict)
	check(19, strings.Repeat("a", 64), ErrConflict)
	check(18, pin, ErrConflict)
	f.checkActive(t, p, ErrConflict)
	img := takeSplitImage(t, f, f.db)
	for _, fault := range []string{"valid", "session", "gap", "wrong flip"} {
		t.Run("C/"+fault, func(t *testing.T) {
			c := completionFor(img.openCell(t))
			tx := c.finish(t)
			flip := 19
			if fault == "wrong flip" {
				flip--
			}
			c.appendCompletion(t, tx, map[string]any{"seq": 20, "flip_seq": flip})
			if q := drift[fault]; q != "" {
				_, err := tx.ExecContext(t.Context(), q)
				platformOK(t, err)
			}
			platformOK(t, tx.Commit())
			want := ErrConflict
			if fault == "valid" {
				want = nil
			}
			checkCompleted(t, splitUsersReader(t, c.db), c.terminal, c.tag, want)
		})
	}
}

func TestSplitFlipRange(t *testing.T) {
	img := splitPlatformImage(t, newInactiveFixture(t))
	for _, seq := range []int64{14, math.MaxInt} {
		f := img.openPlatform(t)
		tx := inventoryTx(t, f.staged.SQL())
		platformOK(t, finishPlatformFixture(t.Context(), tx, f))
		e := f.activationEvent()
		e.detail["flip_seq"] = seq
		e.appendTo(t, tx)
		platformOK(t, tx.Commit())
		want := ErrConflict
		if seq == 14 {
			want = nil
		}
		reader := splitUsersReader(t, f.staged)
		if got := CheckSplitActiveAtFlip(t.Context(), reader, f.installation, f.attempt, f.approval,
			projectTenant, splitAdminNamed, seq, strings.Repeat("b", 64)); got != want {
			t.Fatal("incorrect flip range")
		}
	}
}
