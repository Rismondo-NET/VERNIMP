package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// CheckSplitUsedLocalHistory checks only the additional local profile before
// admission. The caller authenticates the session, schema, complete audit chain
// and external anchor in this same snapshot. No data or authority is returned.
func CheckSplitUsedLocalHistory(ctx context.Context, tx *sql.Tx, actor string) error {
	return checkSplitLoginHistory(ctx, tx, actor, false)
}

// CheckSplitFirstLocalHistory requires the original five initialization
// events and one plain local login with no additional confirmations.
func CheckSplitFirstLocalHistory(ctx context.Context, tx *sql.Tx, actor string) error {
	return checkSplitLoginHistory(ctx, tx, actor, true)
}

func checkSplitLoginHistory(ctx context.Context, tx *sql.Tx, actor string, first bool) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !splitAdminID(actor, "usr_") {
		return ErrConflict
	}
	installation, ok := splitUsersInstance(ctx, tx, "combined", 0)
	var head int
	if !ok || CheckSplitAdministrator(ctx, tx, installation, actor) != nil ||
		!inactiveCheck(ctx, tx, "SELECT count(*)=5"+splitInitialization+")", installation) ||
		tx.QueryRowContext(ctx, `SELECT count(*) FROM main.audit_log`).Scan(&head) != nil {
		return ErrConflict
	}
	// The session belongs to the last activity before any later catalog checks.
	// Without later automatic checks that is the head, as before.
	p, ok := splitLoginHistory(ctx, tx, actor, head, first)
	if !ok || !inactiveCheck(ctx, tx, splitUsedSession, actor, p.anchor, head) ||
		!inactiveInventory(ctx, tx, "combined", p, splitPreview) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// CheckSplitUsedLocalTeams rechecks the used local profile's teams and any
// manual certificates against the original preview boundary, including after
// the session is consumed.
// The caller authenticates the combined snapshot, schema, actor, chain and
// H0 in this transaction and checks any later events independently.
func CheckSplitUsedLocalTeams(ctx context.Context, tx *sql.Tx, actor string, h0 int64) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || h0 < 8 || h0 > math.MaxInt-7 {
		return ErrConflict
	}
	p, ok := splitLoginHistory(ctx, tx, actor, int(h0), false)
	const inventory = `SELECT (SELECT count(*) FROM main.teams)=?1
		AND (SELECT count(*) FROM main.team_member_sources)=?1
		AND NOT EXISTS(SELECT 1 FROM main.team_ca_profiles)
		AND NOT EXISTS(SELECT 1 FROM main.team_dns_profiles)
		AND NOT EXISTS(SELECT 1 FROM main.team_connection_profiles)
		AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups WHERE source<>'` + identitysource.Directory + `')`
	if !ok || !inactiveCheck(ctx, tx, inventory, p.teams) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

const splitUsedSession = `SELECT EXISTS(SELECT 1 FROM main.sessions s
	JOIN main.audit_log e ON e.seq=?2 JOIN main.audit_log prev ON prev.seq=e.seq-1
	WHERE s.user_id=?1 AND s.active_tenant_id IS NULL
	AND typeof(s.created_ms)='integer' AND s.created_ms BETWEEN prev.ts_ms AND e.ts_ms
	AND (prev.action<>'session.sign_in' OR prev.actor<>s.user_id OR s.created_ms>prev.ts_ms)
	AND typeof(s.expires_ms)='integer' AND s.expires_ms>e.ts_ms
	AND typeof(s.last_seen_ms)='integer' AND s.last_seen_ms>=s.created_ms AND s.last_seen_ms<s.expires_ms
	AND s.order_install_confirm=0 AND s.renewal_confirm=0 AND s.host_adoption_confirm=0)
	AND (SELECT count(*)=1 AND typeof(seq)='integer' AND seq=?3 FROM main.sqlite_sequence WHERE name='audit_log')`

type splitLocalProfile struct {
	h0, teams, extraUsers int
	// Ending other sessions does not replace the retained login as the anchor.
	anchor int
	// Rows contributed by manual certificates: one CA profile per used
	// environment, one certificate and manual profile each, and one request,
	// version and key envelope per upload.
	manualProfiles, manualCertificates, manualVersions int
	// Rows contributed by the ACME stock, per table, as split_used_acme.go
	// derived and bound them.
	acme map[string]int
}

// Keep the original H0=5 and H0=6 rules intact. A longer history must
// independently prove every extra event up to the exact approval boundary.
func splitOriginalProfile(ctx context.Context, tx *sql.Tx, role string) (splitLocalProfile, bool) {
	// Automatic checks before bootstrap.used shift the history: only the
	// longer, fully replayed profile can carry them.
	original := role == "platform" || splitBootstrapAt5(ctx, tx) && inactiveCheck(ctx, tx,
		`SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=6 AND action IN ('approval.created','session.sign_in'))`)
	if original {
		logins, ok := splitBootstrapLogins(ctx, tx, role)
		if !ok || logins == 0 {
			return splitLocalProfile{h0: 5}, ok
		}
	}
	var actor string
	var head int
	// Earlier grants of the ACME stock precede the split's own approval;
	// only that one marks the boundary.
	if tx.QueryRowContext(ctx, `SELECT p.created_by, a.seq-1 FROM main.approvals p
		JOIN main.audit_log a ON a.action='approval.created' AND a.object_id=p.id
			AND p.action='activate_tenant_separation' AND a.actor=p.created_by
		JOIN main.audit_log e ON e.seq=a.seq-1
		WHERE a.seq=7 OR (a.seq>=9 AND typeof(a.ts_ms)='integer'
		AND e.ts_ms<=p.created_ms AND p.created_ms<=a.ts_ms
		AND a.prev_hash=e.hash AND typeof(a.hash)='text' AND a.hash<>'' AND a.hash<>e.hash)
		ORDER BY a.seq LIMIT 1`).Scan(&actor, &head) != nil {
		return splitLocalProfile{}, false
	}
	if head == 6 && original {
		return splitLocalProfile{h0: 6}, true
	}
	return splitLoginHistory(ctx, tx, actor, head, false)
}

// Each selected row must occupy the next sequence. Filtering out a malformed
// row therefore leaves a gap. Each profile separately binds the event
// details to the corresponding records in the same snapshot.
// The engine records issuance and delivery as "system"; replay checks
// which actions each actor and outcome may carry.
const splitUsedEventChecks = ` WHERE e.seq BETWEEN ?3 AND ?2
	AND (e.actor=?1 COLLATE BINARY OR e.actor='system' COLLATE BINARY OR e.actor='system:update' COLLATE BINARY
		OR (e.actor='anonymous' AND e.outcome='denied' AND e.action IN ('request.denied','request.denied.repeated'))
		OR EXISTS(SELECT 1 FROM main.users WHERE id=e.actor COLLATE BINARY) OR (e.actor='cli' AND e.action='backup.created' AND e.object_type='instance'))
	AND (e.outcome IN ('ok','failed') OR (e.outcome='denied' AND e.action IN ('session.reauthenticate','session.reauthenticate.repeated','request.denied','request.denied.repeated')))
	AND typeof(e.actor)='text' AND typeof(e.outcome)='text'
	AND typeof(e.ts_ms)='integer' AND typeof(b.ts_ms)='integer' AND e.ts_ms>=b.ts_ms AND b.ts_ms>0
	AND typeof(b.hash)='text' AND b.hash<>'' AND e.prev_hash=b.hash COLLATE BINARY
	AND typeof(e.hash)='text' AND e.hash<>b.hash AND length(e.hash)=64 AND instr(e.hash,char(0))=0
	AND e.hash NOT GLOB '*[^0-9a-f]*' AND e.hash<>hex(zeroblob(32))
	AND typeof(e.detail)='text' AND length(CAST(e.detail AS BLOB))<=32768`

const splitUsedEvents = `SELECT e.seq,e.action,e.object_id,e.detail,
	coalesce(t.name,''),coalesce(t.allowed_name_patterns,''),e.ts_ms,b.ts_ms,b.hash,e.hash,e.actor,e.object_type,e.outcome
	FROM main.audit_log e JOIN main.audit_log b ON b.seq=e.seq-1
	LEFT JOIN main.teams t ON e.action='team.create' AND e.object_id=t.id COLLATE BINARY
	LEFT JOIN main.team_member_sources m ON m.team_id=t.id AND m.source='local'
		AND m.principal=?1 COLLATE BINARY AND m.access='manage'` + splitUsedEventChecks + `
	AND (((e.action IN ('session.sign_in','session.sign_out') AND e.object_type='user' AND e.object_id=e.actor)
		OR (e.action='team.create' AND e.object_type='team' AND m.team_id IS NOT NULL
		AND typeof(t.id)='text' AND typeof(t.name)='text' AND length(CAST(t.name AS BLOB))<=64
		AND typeof(t.allowed_name_patterns)='text' AND length(CAST(t.allowed_name_patterns AS BLOB))<=26000)
		OR (e.action IN ('manual.csr.created','manual.csr.downloaded','manual.csr.cancelled',
			'version.manual_uploaded','version.downloaded')
		AND e.object_type='certificate' AND typeof(e.object_id)='text'))
		AND (e.actor=?1 COLLATE BINARY OR e.action IN ('session.sign_in','session.sign_out')) AND e.outcome='ok'
	OR (e.action NOT IN ('session.sign_in','session.sign_out','team.create','manual.csr.created','manual.csr.downloaded',
			'manual.csr.cancelled','version.manual_uploaded','version.downloaded')
		AND typeof(e.action)='text' AND typeof(e.object_type)='text' AND typeof(e.object_id)='text'))
	ORDER BY e.seq`

func splitLoginHistory(ctx context.Context, tx *sql.Tx, actor string, head int, first bool) (splitLocalProfile, bool) {
	var directoryActor bool
	if first && head != 6 || !first && head < 8 || head > math.MaxInt-7 || !splitAdminID(actor, "usr_") ||
		tx.QueryRowContext(ctx, `SELECT idp_subject<>'' FROM main.users WHERE id=? AND role='admin' AND disabled=0 AND retired=0`, actor).Scan(&directoryActor) != nil || (first && directoryActor) {
		return splitLocalProfile{}, false
	}
	// bootstrap.used at seq 5 was checked by splitInitialization. Otherwise
	// replay from seq 5: only automatic checks or offline backups may precede bootstrap.used.
	booted := splitBootstrapAt5(ctx, tx)
	start := 5
	if booted {
		start = 6
	}
	accounts, ok := splitAccountStart(ctx, tx)
	if !ok {
		return splitLocalProfile{}, false
	}
	// Existing stock predates directory sign-in. Keep its original owner
	// separate from the administrator confirming the conversion.
	owner := actor
	if directoryActor {
		for id := range accounts {
			owner = id
		}
	}
	rows, err := tx.QueryContext(ctx, splitUsedEvents, owner, head, start)
	if err != nil {
		return splitLocalProfile{}, false
	}
	defer rows.Close()
	seen := make(map[string]bool)
	hashes := make(map[string]bool)
	manual := newSplitManualHistory()
	acme := newSplitACMEHistory(owner)
	updater := &splitUpdaterHistory{admin: owner}
	last, anchor, teamSeq := start-1, 0, 0
	signedIn := false
	// Logout records identify the account, not the browser. Expiry has no
	// audit event. Track possible sessions, never use them as credentials.
	sessions := make(map[string]int)
	var adminLogins []int64
	var directory splitSignInHistory
	var session int64
	var lastLogin int
	var revoked bool
	for rows.Next() {
		var seq int
		var ts, prev int64
		var action, id, detail, name, patterns, predecessor, hash, by, kind, outcome string
		if rows.Scan(&seq, &action, &id, &detail, &name, &patterns, &ts, &prev, &predecessor, &hash, &by, &kind, &outcome) != nil ||
			seq != last+1 || hashes[hash] {
			return splitLocalProfile{}, false
		}
		hashes[hash] = true
		acme.at(seq, hash)
		if !booted && action != "bootstrap.used" && by != splitUpdaterActor && by != "cli" {
			return splitLocalProfile{}, false
		}
		if outcome == "denied" {
			// A refused confirmation neither creates a login nor changes
			// the login that must be proven by the surviving browser.
			if kind != "" || id != "" || !accounts[by].confirmationDenied(action, detail, ts, by == "anonymous" && revoked) {
				return splitLocalProfile{}, false
			}
			last = seq
			continue
		}
		if by != splitUpdaterActor && action != "update.check_intent" && action != "update.check_result" && action != "session.others_signed_out" {
			anchor = seq
		}
		if by == "cli" {
			// Scheduled and pre-update backups have no interactive request.
			// Bind their receipt to the immediately preceding audit head.
			if action != "backup.created" || kind != "instance" || outcome != "ok" ||
				acme.backupSeq != 0 || acme.spent != "" || acme.excluding != "" {
				return splitLocalProfile{}, false
			}
			acme.backupSeq, acme.backupHash, acme.inst = seq-1, predecessor, id
			if !acme.backup(action, id, detail) {
				return splitLocalProfile{}, false
			}
			last = seq
			continue
		}
		if by == splitUpdaterActor || strings.HasPrefix(action, "update.") {
			// An Entra administrator may perform the final catalog check.
			updateSession := session
			if directoryActor {
				updater.admin = owner
				if by == actor && (action == "update.check_intent" || action == "update.check_result") {
					updater.admin = actor
				}
				updateSession = 0
				if sessions[by] > 0 && accounts[by].role == "admin" {
					updateSession = ts
				}
			}
			// No updater event may separate the ACME steps one transaction writes.
			if acme.spent != "" || acme.excluding != "" || acme.backupSeq != 0 ||
				!updater.event(by, action, kind, id, outcome, detail, updateSession) {
				return splitLocalProfile{}, false
			}
			last = seq
			continue
		}
		switch action {
		case "bootstrap.used":
			if booted || accounts[by].name == "" || kind != "user" || id != by || outcome != "ok" {
				return splitLocalProfile{}, false
			}
			booted = true
		case "session.sign_in":
			if !accounts[by].login(detail) {
				return splitLocalProfile{}, false
			}
			sessions[by]++
			if by == actor {
				lastLogin = seq
				adminLogins = append(adminLogins, ts)
				signedIn, session = true, ts
			}
		case "session.others_signed_out":
			// Only the confirming browser survives. The actual row must still
			// match the login anchor in splitUsedSession before admission.
			var d struct {
				Count int `json:"count"`
			}
			total := 0
			for _, n := range sessions {
				total += n
			}
			if sessions[by] == 0 || accounts[by].role != "admin" || accounts[by].disabled || accounts[by].retired ||
				kind != "user" || id != by || outcome != "ok" || acme.spent != "" || acme.excluding != "" || acme.backupSeq != 0 ||
				json.Unmarshal([]byte(detail), &d) != nil || d.Count < 1 || d.Count >= total || detail != jsonString(d) {
				return splitLocalProfile{}, false
			}
			clear(sessions)
			revoked = true
			sessions[by] = 1
			if by == actor {
				adminLogins = []int64{session}
			} else {
				signedIn, session, adminLogins = false, 0, nil
			}
		case "session.sign_out":
			if sessions[by] == 0 || detail != "{}" {
				return splitLocalProfile{}, false
			}
			sessions[by]--
			if by == actor {
				adminLogins = adminLogins[:len(adminLogins)-1]
				signedIn, session = len(adminLogins) > 0, 0
				if signedIn {
					session = adminLogins[len(adminLogins)-1]
				}
			}
		case "sign_in.configured", "sign_in.credential_prepared", "sign_in.credential_discarded", "sign_in.tested", "sign_in.credential_activated", "sign_in.deactivated":
			if sessions[by] == 0 || accounts[by].role != "admin" || kind != "sign_in" || id != "sign-in" || outcome != "ok" ||
				!directory.event(action, detail) {
				return splitLocalProfile{}, false
			}
		case "user.created", "user.role_changed", "user.retire", "user.enabled", "user.disabled", "user.change_role", "user.reset_password", "user.change_password":
			if outcome != "ok" || kind != "user" || acme.spent != "" || acme.excluding != "" || acme.backupSeq != 0 {
				return splitLocalProfile{}, false
			}
			if action == "user.role_changed" || action == "user.created" && by == id {
				if !directory.active || !accounts.directoryChange(by, action, id, detail) {
					return splitLocalProfile{}, false
				}
			} else if sessions[by] == 0 || (accounts[by].role != "admin" && action != "user.change_password") ||
				!accounts.change(by, action, id, detail) {
				return splitLocalProfile{}, false
			}
			if accounts[id].disabled || action == "user.reset_password" || action == "user.change_role" {
				delete(sessions, id)
				if id == actor {
					signedIn, session, adminLogins = false, 0, nil
				}
			}
		case "setup_guide.changed":
			if acme.spent != "" || acme.excluding != "" || acme.backupSeq != 0 ||
				sessions[by] == 0 || accounts[by].role != "admin" || (by != actor && by != owner) || outcome != "ok" || kind != "setup_guide" || id != "installation" || detail != splitGuideShown {
				return splitLocalProfile{}, false
			}
		case "team.create":
			if sessions[owner] == 0 || accounts[owner].role != "admin" || seq == head || seen[id] || !splitUsedTeam(owner, id, name, patterns, detail) {
				return splitLocalProfile{}, false
			}
			seen[id] = true
			teamSeq = seq
		case "manual.csr.created", "manual.csr.downloaded", "manual.csr.cancelled", "version.manual_uploaded", "version.downloaded":
			// Manual-certificate work by the same admin inside a session.
			// The history is replayed here and bound to the rows below.
			if sessions[owner] == 0 || accounts[owner].role != "admin" || !manual.event(action, id, detail, ts, prev) {
				return splitLocalProfile{}, false
			}
		default:
			// The ACME stock: the admin's objects and grants in a session and
			// the engine's issuance and delivery for them.
			if !acme.event(by, action, kind, id, outcome, detail, ts, prev, sessions[owner] > 0 && accounts[owner].role == "admin") {
				return splitLocalProfile{}, false
			}
		}
		last = seq
	}
	if last != head || (directoryActor && lastLogin != anchor) || !signedIn || !booted || !updater.idle() || anchor == 0 || anchor == teamSeq ||
		rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return splitLocalProfile{}, false
	}
	// Even if every logout ended the newest browser, any other unmatched
	// administrator sign-in must be old enough to have expired silently.
	// Preview separately checks the actual rows and the final login.
	if n := len(adminLogins); n > 1 && session-adminLogins[n-2] <= SessionIdle.Milliseconds() {
		return splitLocalProfile{}, false
	}
	if !accounts.match(ctx, tx) || !directory.match(ctx, tx) {
		return splitLocalProfile{}, false
	}
	p := splitLocalProfile{h0: head, teams: len(seen), anchor: anchor, extraUsers: len(accounts) - 1}
	if !manual.empty() || !inactiveCheck(ctx, tx, splitManualAbsent) {
		if manual.empty() || !manual.rows(ctx, tx, &p) {
			return splitLocalProfile{}, false
		}
	}
	// Always bound, also when empty: no stock row may exist without history.
	if !acme.rows(ctx, tx, &p) || !p.stockTotals(ctx, tx) {
		return splitLocalProfile{}, false
	}
	return p, true
}

func splitBootstrapAt5(ctx context.Context, tx *sql.Tx) bool {
	return inactiveCheck(ctx, tx, `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=5 AND action='bootstrap.used')`)
}

// Without manual history, no manual row may exist. Certificate keys are
// counted against both profiles by stockTotals.
const splitManualAbsent = `SELECT NOT EXISTS(SELECT 1 FROM main.manual_certificate_requests)
	AND NOT EXISTS(SELECT 1 FROM main.manual_certificate_profiles)
	AND NOT EXISTS(SELECT 1 FROM main.ca_profiles WHERE source='manual')`

var splitTeamName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// SaveTeam emits three nulls for omitted lists or three empty arrays for
// the console. Compare whole encodings to reject mixed or duplicate fields.
func splitUsedTeam(actor, id, name, raw, detail string) bool {
	var patterns []string
	if !splitAdminID(id, "team_") || !splitTeamName.MatchString(name) || name != strings.TrimSpace(name) ||
		json.Unmarshal([]byte(raw), &patterns) != nil || patterns == nil || len(patterns) > 100 || jsonString(patterns) != raw {
		return false
	}
	for i, pattern := range patterns {
		if pattern != strings.ToLower(pattern) || !namepolicy.ValidDNSName(strings.TrimPrefix(pattern, "*.")) ||
			i > 0 && patterns[i-1] >= pattern {
			return false
		}
	}
	encoded := func(profiles []string) string {
		return jsonString(map[string]any{
			"name": name, "allowedNamePatterns": patterns,
			"memberSources": []TeamMemberSource{{Source: "local", Principal: actor, Access: "manage"}},
			"caProfileIds":  profiles, "dnsProfileIds": profiles, "connectionProfileIds": profiles,
		})
	}
	return detail == encoded(nil) || detail == encoded([]string{})
}
