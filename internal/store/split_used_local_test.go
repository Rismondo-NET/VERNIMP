package store

import (
	"database/sql"
	"fmt"
	"math"
	"strings"
	"testing"
)

const usedSplitSession = `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
	VALUES(lower(hex(randomblob(32))),'` + splitAdminNamed + `',lower(hex(randomblob(32))),3,8,3)`

func usedSplitTeam(t *testing.T, tx *sql.Tx, name string) splitLoginEvent {
	t.Helper()
	team := Team{ID: NewID("team"), Name: name, AllowedNamePatterns: []string{"*.example.test"}}
	platformOK(t, CreateTeam(t.Context(), tx, team))
	_, err := tx.ExecContext(t.Context(), `INSERT INTO team_member_sources VALUES(?,'local',?,'manage')`, team.ID, splitAdminNamed)
	platformOK(t, err)
	e := localSplitLogin()
	e.kind, e.id, e.action = "team", team.ID, "team.create"
	e.detail = `{"allowedNamePatterns":["*.example.test"],"caProfileIds":null,"connectionProfileIds":null,"dnsProfileIds":null,"memberSources":[{"TeamID":"","Source":"local","Principal":"` + splitAdminNamed + `","Access":"manage"}],"name":"` + name + `"}`
	return e
}

// Append only. Fixture hashes model the links checked by the store. The app
// authenticates the real audit chain and the independent external anchor.
func appendUsedSplit(t *testing.T, tx *sql.Tx, events []splitLoginEvent) string {
	t.Helper()
	prev := "fixture"
	for i, e := range events {
		if e.prev == "fixture" {
			e.prev = prev
		}
		if e.hash == "fixture-login" {
			e.hash = fmt.Sprintf("%064x", i+6)
		}
		e.appendTo(t, tx)
		prev = e.hash
	}
	return prev
}

func usedSplitEvents() (in, out, last splitLoginEvent) {
	in = localSplitLogin()
	out, last = in, in
	out.action, out.detail = "session.sign_out", "{}"
	last.detail, last.ts = `{"source":"2001:db8::8"}`, 3
	return
}

func checkUsedSplit(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitUsedLocalHistory(t.Context(), tx, splitAdminNamed); got != want || transientChanges(t, tx) != before {
		t.Fatalf("used snapshot got %v, want %v without writes", got, want)
	}
}

func TestSplitUsedLocalProfileLists(t *testing.T) {
	f := splitBootstrapOnly(t, open(t))
	in, out, last := usedSplitEvents()
	for _, tc := range []struct {
		name, ca, connection, dns string
		want                      error
	}{
		{"omitted input", "null", "null", "null", nil},
		{"console", "[]", "[]", "[]", nil},
		{"only ca empty", "[]", "null", "null", ErrConflict},
		{"only connection empty", "null", "[]", "null", ErrConflict},
		{"only dns empty", "null", "null", "[]", ErrConflict},
		{"only ca null", "null", "[]", "[]", ErrConflict},
		{"only connection null", "[]", "null", "[]", ErrConflict},
		{"only dns null", "[]", "[]", "null", ErrConflict},
		{"ca", `["fixture"]`, "[]", "[]", ErrConflict},
		{"connection", "[]", `["fixture"]`, "[]", ErrConflict},
		{"dns", "[]", "[]", `["fixture"]`, ErrConflict},
		{"extra field", `[],"extra":[]`, "[]", "[]", ErrConflict},
		{"duplicate key", `[],"caProfileIds":[]`, "[]", "[]", ErrConflict},
		{"noncanonical", "[ ]", "[]", "[]", ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			_, err := tx.ExecContext(t.Context(), usedSplitSession)
			platformOK(t, err)
			team := usedSplitTeam(t, tx, "Local")
			team.detail = strings.NewReplacer(
				`"caProfileIds":null`, `"caProfileIds":`+tc.ca,
				`"connectionProfileIds":null`, `"connectionProfileIds":`+tc.connection,
				`"dnsProfileIds":null`, `"dnsProfileIds":`+tc.dns,
			).Replace(team.detail.(string))
			appendUsedSplit(t, tx, []splitLoginEvent{in, team, out, last})
			checkUsedSplit(t, tx, tc.want)
		})
	}
}

func TestSplitUsedLocalHistory(t *testing.T) {
	f := splitBootstrapOnly(t, open(t))
	in, out, last := usedSplitEvents()
	for _, name := range []string{"minimal", "two teams", "legacy", "unclosed", "extra logout", "second login",
		"other sessions", "empty count", "all counted", "extra detail", "wrong signer",
		"revoked poll", "poll before revocation", "unrelated denial",
		"team outside", "team twice", "last team", "wrong actor", "wrong object", "denied", "method", "zone", "padded",
		"logout detail", "team detail", "team update", "team grant", "blob", "unknown", "bad link", "same hash",
		"early", "fraction", "missing session", "extra session", "wrong session time", "missing team", "extra team", "extra grant"} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			if name != "missing session" {
				_, err := tx.ExecContext(t.Context(), usedSplitSession)
				platformOK(t, err)
			}
			if name == "minimal" || name == "legacy" {
				if name == "legacy" {
					appendUsedSplit(t, tx, []splitLoginEvent{last})
					checkUsedSplit(t, tx, ErrConflict)
					return
				}
				appendUsedSplit(t, tx, []splitLoginEvent{in, out, last})
				checkUsedSplit(t, tx, nil)
				return
			}
			team := usedSplitTeam(t, tx, "Local")
			events := []splitLoginEvent{in, team, out, last}
			want := ErrConflict
			var drift string
			switch name {
			case "revoked poll", "poll before revocation", "unrelated denial":
				end, denied := last, last
				end.action, end.detail = "session.others_signed_out", `{"count":1}`
				denied.kind, denied.id, denied.actor, denied.action, denied.outcome = "", "", "anonymous", "request.denied", "denied"
				denied.detail = `{"method":"GET","path":"/api/v1/session","source":"192.0.2.3","status":401}`
				events = []splitLoginEvent{in, team, last, end, denied}
				if name == "revoked poll" {
					want = nil
				} else if name == "poll before revocation" {
					events[3], events[4] = denied, end
				} else {
					events[4].actor = splitAdminNamed
					events[4].detail = `{"method":"POST","path":"/api/v1/users","source":"192.0.2.3","status":403}`
				}
			case "other sessions", "empty count", "all counted", "extra detail", "wrong signer":
				end := last
				end.action, end.detail = "session.others_signed_out", `{"count":1}`
				switch name {
				case "other sessions":
					want = nil
				case "empty count":
					end.detail = `{"count":0}`
				case "all counted":
					end.detail = `{"count":2}`
				case "extra detail":
					end.detail = `{"count":1,"extra":1}`
				case "wrong signer":
					end.actor = splitAdminOther
				}
				events = []splitLoginEvent{in, team, last, end}
			case "two teams":
				events = []splitLoginEvent{in, team, usedSplitTeam(t, tx, "Local 2"), out, last}
				want = nil
			case "unclosed":
				events = []splitLoginEvent{in, team, last}
			case "extra logout":
				events = []splitLoginEvent{in, team, out, out, last}
			case "second login":
				events = []splitLoginEvent{in, team, in, out, last}
			case "team outside":
				events = []splitLoginEvent{in, out, team, last}
			case "team twice":
				events = []splitLoginEvent{in, team, team, out, last}
			case "last team":
				lastTeam := team
				lastTeam.ts = 3
				events = []splitLoginEvent{in, out, last, lastTeam}
			case "wrong actor":
				events[1].actor = splitAdminOther
			case "wrong object":
				events[2].id = splitAdminOther
			case "denied":
				events[3].outcome = "denied"
			case "method":
				events[3].detail = `{"method":"ldap","source":"192.0.2.3"}`
			case "zone":
				events[3].detail = `{"source":"fe80::1%test"}`
			case "padded":
				events[3].detail = splitLoginDetail + " "
			case "logout detail":
				events[2].detail = "null"
			case "team detail":
				events[1].detail = strings.Replace(team.detail.(string), `"name":`, `"name":"Local","name":`, 1)
			case "team update":
				events[1].action = "team.update"
			case "team grant":
				events[1].detail = strings.Replace(team.detail.(string), "manage", "read", 1)
			case "blob":
				events[2].detail = []byte("{}")
			case "unknown":
				events[1].action = "unknown"
			case "bad link":
				events[2].prev = "other"
			case "same hash":
				events[2].hash = fmt.Sprintf("%064x", 7)
			case "early":
				events[2].ts = 1
			case "fraction":
				events[2].ts = 2.5
			case "extra session":
				drift = usedSplitSession
			case "wrong session time":
				drift = "UPDATE sessions SET created_ms=1"
			case "missing team":
				drift = "DELETE FROM team_member_sources; DELETE FROM teams"
			case "extra team":
				usedSplitTeam(t, tx, "Other")
			case "extra grant":
				drift = `INSERT INTO team_member_sources SELECT id,'ldap','other','manage' FROM teams`
			}
			if drift != "" {
				_, err := tx.ExecContext(t.Context(), drift)
				platformOK(t, err)
			}
			appendUsedSplit(t, tx, events)
			checkUsedSplit(t, tx, want)
		})
	}
}

func TestSplitUsedLocalTeams(t *testing.T) {
	ctx := t.Context()
	f := splitBootstrapOnly(t, open(t))
	tx := inventoryTx(t, f.db.SQL())
	in, out, last := usedSplitEvents()
	team := usedSplitTeam(t, tx, "Local")
	team.detail = strings.ReplaceAll(team.detail.(string), ":null", ":[]")
	prev := appendUsedSplit(t, tx, []splitLoginEvent{in, team, out, last})
	const h0 = 9
	platformOK(t, CheckSplitUsedLocalTeams(ctx, tx, splitAdminNamed, h0))
	f.registerAdmission(t, tx)
	f.appendAdmission(t, tx, prev)
	f.checkAdmission(t, tx, nil)
	platformOK(t, tx.Commit())

	reader := splitUsersReader(t, f.db)
	platformOK(t, CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, h0))
	if CheckSplitUsedLocalTeams(ctx, reader, splitAdminOther, h0) != ErrConflict ||
		CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, h0+3) != ErrConflict ||
		CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, 6) != ErrConflict {
		t.Fatal("incorrect actor or boundary accepted")
	}
	platformOK(t, reader.Rollback())
	for name, statement := range map[string]string{
		"name":        "UPDATE teams SET name='local'",
		"patterns":    "UPDATE teams SET allowed_name_patterns='[]'",
		"grant":       "UPDATE team_member_sources SET access='read'",
		"missing":     "DELETE FROM teams",
		"extra team":  "INSERT INTO teams(id,name) VALUES('extra','Other')",
		"extra grant": "INSERT INTO team_member_sources SELECT id,'local','other','manage' FROM teams",
		"group":       "INSERT INTO verified_team_groups SELECT id,'ldap','other' FROM users",
		"profile": `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Fixture','','staging',1);
			INSERT INTO team_ca_profiles SELECT id,'ca' FROM teams`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			_, err := tx.ExecContext(t.Context(), statement)
			platformOK(t, err)
			before := transientChanges(t, tx)
			if CheckSplitUsedLocalTeams(t.Context(), tx, splitAdminNamed, h0) != ErrConflict || transientChanges(t, tx) != before {
				t.Fatal("expected read-only refusal after team drift")
			}
		})
	}
}

func TestSplitUsedLocalPhases(t *testing.T) {
	ctx := t.Context()
	f := splitBootstrapOnly(t, open(t))
	f.staged = open(t)
	tx := inventoryTx(t, f.db.SQL())
	in, out, last := usedSplitEvents()
	team := usedSplitTeam(t, tx, "Local")
	prev := appendUsedSplit(t, tx, []splitLoginEvent{in, out, in, team, out, in, out, last})
	_, err := tx.ExecContext(ctx, usedSplitSession)
	platformOK(t, err)
	platformOK(t, tx.Commit())
	reader := splitUsersReader(t, f.db)
	checkUsedSplit(t, reader, nil)
	if CheckSplitUsedLocalHistory(ctx, reader, splitAdminOther) != ErrConflict {
		t.Fatal("foreign preview actor")
	}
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
		"name":       "UPDATE teams SET name='local'",
		"patterns":   `UPDATE teams SET allowed_name_patterns='["other.example.test"]'`,
		"grant":      "UPDATE team_member_sources SET access='read'",
		"principal":  "UPDATE team_member_sources SET principal='other'",
		"source":     "UPDATE team_member_sources SET source='ldap'",
		"additional": "INSERT INTO team_member_sources SELECT id,'local','other','manage' FROM teams",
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
	for _, fault := range []string{"valid", "grant", "name", "wrong flip"} {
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

func TestSplitUsedLocalFlipRange(t *testing.T) {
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
