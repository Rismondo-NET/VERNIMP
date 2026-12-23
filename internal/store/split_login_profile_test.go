package store

import "testing"

const splitLoginDetail = `{"source":"192.0.2.40"}`

// Build each history by insertion only. The synthetic hashes test linkage,
// not the caller's separate authentication of the chain.
type splitLoginEvent struct {
	actor, action, kind, id, outcome, prev, hash string
	ts, detail                                   any
}

func localSplitLogin() splitLoginEvent {
	return splitLoginEvent{splitAdminNamed, "session.sign_in", "user", splitAdminNamed, "ok", "fixture", "fixture-login", 2, splitLoginDetail}
}

func (e splitLoginEvent) appendTo(t *testing.T, q Querier) {
	t.Helper()
	_, err := q.ExecContext(t.Context(), `INSERT INTO main.audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash,detail)
		VALUES(?,?,?,?,?,?,?,?,?)`, e.ts, e.actor, e.action, e.kind, e.id, e.outcome, e.prev, e.hash, e.detail)
	platformOK(t, err)
}

func loginProfileFixture(t *testing.T, e splitLoginEvent) inactiveFixture {
	t.Helper()
	f := inactiveBootstrapFixture(t, open(t), open(t))
	e.appendTo(t, f.db.SQL())
	f.appendAdmissionAndBackup(t, f.db.SQL(), e.hash)
	return stageInactiveFixture(t, f)
}

func TestSplitLoginProfileBoundary(t *testing.T) {
	f := loginProfileFixture(t, localSplitLogin())
	b := DatabaseRole{Role: "combined"}
	f.check(t, f.platform, DatabaseRole{Role: "platform", Preparing: true}, nil)
	f.check(t, f.source, b, nil)
	writer := inventoryTx(t, f.db.SQL())
	f.check(t, writer, b, nil)
	f.flip(t, writer)
	f.check(t, writer, f.tenant(), nil)
	platformOK(t, writer.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	pinned := splitUsersReader(t, f.db)
	f.check(t, pinned, f.tenant(), nil)
	f.checkCompact(t, pinned, nil)
	c := completionFor(f)
	checkCompleted(t, pinned, c.terminal, c.tag, ErrConflict)
	tx := c.finish(t)
	c.appendCompletion(t, tx, map[string]any{"seq": 13, "flip_seq": 12})
	checkCompleted(t, tx, c.terminal, c.tag, ErrConflict)
	platformOK(t, tx.Commit())
	checkCompleted(t, pinned, c.terminal, c.tag, ErrConflict)
	platformOK(t, pinned.Rollback())
	platformOK(t, f.db.Close())
	reader := splitUsersReader(t, f.db)
	checkCompleted(t, reader, c.terminal, c.tag, nil)
	f.check(t, reader, f.tenant(), ErrConflict)
}

// Events before the approval are history: whatever they say, the profile stays
// the same. Only the conversion's own events have a fixed place and content.
func TestSplitLoginProfileHistory(t *testing.T) {
	t.Parallel()
	f := inactiveBootstrapFixture(t, open(t), open(t))
	b := DatabaseRole{Role: "combined"}
	for name, change := range map[string]func(*splitLoginEvent){
		"actor":   func(e *splitLoginEvent) { e.actor, e.id = splitAdminOther, splitAdminOther },
		"unknown": func(e *splitLoginEvent) { e.action, e.kind = "example.unknown", "example" },
		"denied":  func(e *splitLoginEvent) { e.outcome = "denied" },
		"clock":   func(e *splitLoginEvent) { e.ts = 9 },
		"empty":   func(e *splitLoginEvent) { e.detail = "" },
		"zone":    func(e *splitLoginEvent) { e.detail = `{"source":"fe80::1%lab"}` },
	} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			e := localSplitLogin()
			change(&e)
			e.appendTo(t, tx)
			f.appendAdmissionAndBackup(t, tx, e.hash)
			f.check(t, tx, b, nil)
		})
	}
	t.Run("misplaced", func(t *testing.T) {
		tx := inventoryTx(t, f.db.SQL())
		f.appendAdmissionAndBackup(t, tx, "")
		localSplitLogin().appendTo(t, tx)
		f.check(t, tx, b, ErrConflict)
	})
}

func TestSplitLoginProfileDrift(t *testing.T) {
	t.Parallel()
	f := loginProfileFixture(t, localSplitLogin())
	tx := inventoryTx(t, f.db.SQL())
	drift := map[string]string{
		"session": projectSession, "disabled": `UPDATE users SET disabled=1`,
		"directory": `UPDATE users SET directory_verified_ms=1`,
		"creator":   `UPDATE approvals SET created_by='` + splitAdminOther + `'`,
	}
	t.Run("B", func(t *testing.T) { f.drift(t, tx, DatabaseRole{Role: "combined"}, drift) })
	f.flip(t, tx)
	t.Run("F", func(t *testing.T) { f.drift(t, tx, f.tenant(), drift) })
	platformOK(t, tx.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	img := takeSplitImage(t, f, f.db)
	for _, tc := range []struct {
		name        string
		seq, flip   int
		prev, extra string
	}{
		{"gap", 14, 12, "fixture", ""},
		{"legacy-flip", 13, 11, "fixture", ""},
		{"prev", 13, 12, "other", ""},
		{"session", 13, 12, "fixture", projectSession},
		{"counter", 13, 12, "fixture", `UPDATE main.sqlite_sequence SET seq=12 WHERE name='audit_log'`},
		{"tail", 13, 12, "fixture", `INSERT INTO main.audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(8,'fixture','later','ok','fixture-completed','later')`},
	} {
		t.Run("C/"+tc.name, func(t *testing.T) {
			c := completionFor(img.openCell(t))
			tx := c.finish(t)
			c.appendCompletion(t, tx, map[string]any{"seq": tc.seq, "flip_seq": tc.flip, "prev": tc.prev})
			if tc.extra != "" {
				_, err := tx.ExecContext(t.Context(), tc.extra)
				platformOK(t, err)
			}
			platformOK(t, tx.Commit())
			reader := splitUsersReader(t, c.db)
			checkTerminalRead(t, reader, c.terminal, c.tag, nil)
			checkCompleted(t, reader, c.terminal, c.tag, ErrConflict)
		})
	}
}
