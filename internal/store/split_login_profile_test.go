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

func TestSplitLoginProfileEvent(t *testing.T) {
	t.Parallel()
	f := inactiveBootstrapFixture(t, open(t), open(t))
	b := DatabaseRole{Role: "combined"}
	// Every child starts from exactly the five bootstrap events. Nothing
	// appended by a child is committed or used in another child's history.
	check := func(t *testing.T, e splitLoginEvent, nextPrev string, want error) {
		t.Helper()
		tx := inventoryTx(t, f.db.SQL())
		e.appendTo(t, tx)
		f.appendAdmissionAndBackup(t, tx, nextPrev)
		f.check(t, tx, b, want)
	}
	for name, change := range map[string]func(*splitLoginEvent){
		"actor":       func(e *splitLoginEvent) { e.actor = splitAdminOther },
		"object":      func(e *splitLoginEvent) { e.id = splitAdminOther },
		"other-user":  func(e *splitLoginEvent) { e.actor, e.id = splitAdminOther, splitAdminOther },
		"kind":        func(e *splitLoginEvent) { e.kind = "instance" },
		"action":      func(e *splitLoginEvent) { e.action = "session.sign_out" },
		"denied":      func(e *splitLoginEvent) { e.outcome = "denied" },
		"early":       func(e *splitLoginEvent) { e.ts = 1 },
		"late":        func(e *splitLoginEvent) { e.ts = 4 },
		"fraction":    func(e *splitLoginEvent) { e.ts = 2.5 },
		"predecessor": func(e *splitLoginEvent) { e.prev = "other" },
		"empty-hash":  func(e *splitLoginEvent) { e.hash = "" },
		"same-hash":   func(e *splitLoginEvent) { e.hash = e.prev },
	} {
		t.Run(name, func(t *testing.T) {
			e := localSplitLogin()
			change(&e)
			check(t, e, e.hash, ErrConflict)
		})
	}
	t.Run("successor", func(t *testing.T) { check(t, localSplitLogin(), "other", ErrConflict) })
	for name, detail := range map[string]any{
		"missing": `{}`, "broken": `{`, "not-text": []byte(splitLoginDetail), "null": `{"source":null}`,
		"duplicate": `{"source":"192.0.2.40","source":"192.0.2.40"}`,
		"escaped":   `{"source":"192.0.2.\u0034\u0030"}`, "padding": splitLoginDetail + " ",
		"extra": `{"source":"192.0.2.40","x":1}`, "nul": splitLoginDetail + "\x00",
		"directory": `{"method":"directory","source":"192.0.2.40"}`,
		"ldap":      `{"method":"ldap","source":"192.0.2.40"}`,
		"install":   `{"orderInstallConfirm":true,"source":"192.0.2.40"}`,
		"renewal":   `{"renewalConfirm":true,"source":"192.0.2.40"}`,
		"adoption":  `{"hostAdoptionConfirm":true,"source":"192.0.2.40"}`,
		"hostname":  `{"source":"host.invalid"}`, "empty": `{"source":""}`,
		"port": `{"source":"192.0.2.40:443"}`, "leading-zero": `{"source":"192.0.2.040"}`,
		"zone": `{"source":"fe80::1%lab"}`, "brackets": `{"source":"[2001:db8::1]"}`,
		"upper": `{"source":"2001:DB8::1"}`, "expanded": `{"source":"2001:db8:0:0:0:0:0:1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := localSplitLogin()
			e.detail = detail
			check(t, e, e.hash, ErrConflict)
		})
	}
	t.Run("twice", func(t *testing.T) {
		tx := inventoryTx(t, f.db.SQL())
		e := localSplitLogin()
		e.appendTo(t, tx)
		e.prev, e.hash = e.hash, "second"
		e.appendTo(t, tx)
		f.appendAdmissionAndBackup(t, tx, e.hash)
		f.check(t, tx, b, ErrConflict)
	})
	t.Run("misplaced", func(t *testing.T) {
		tx := inventoryTx(t, f.db.SQL())
		f.appendAdmissionAndBackup(t, tx, "")
		localSplitLogin().appendTo(t, tx)
		f.check(t, tx, b, ErrConflict)
	})
	t.Run("ipv6", func(t *testing.T) {
		e := localSplitLogin()
		e.ts, e.detail = 3, `{"source":"2001:db8::40"}`
		check(t, e, e.hash, nil)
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

func TestSplitLoginProfileInvalidAcrossPhases(t *testing.T) {
	t.Parallel()
	e := localSplitLogin()
	e.detail = `{"source":"2001:db8::40%lab"}`
	f := loginProfileFixture(t, e)
	f.check(t, f.source, DatabaseRole{Role: "combined"}, ErrConflict)
	tx := inventoryTx(t, f.db.SQL())
	f.flip(t, tx)
	f.check(t, tx, f.tenant(), ErrConflict)
	platformOK(t, tx.Commit())
	c := completionFor(f)
	tx = c.finish(t)
	c.appendCompletion(t, tx, map[string]any{"seq": 13, "flip_seq": 12})
	platformOK(t, tx.Commit())
	reader := splitUsersReader(t, c.db)
	checkTerminalRead(t, reader, c.terminal, c.tag, nil)
	checkCompleted(t, reader, c.terminal, c.tag, ErrConflict)
}
