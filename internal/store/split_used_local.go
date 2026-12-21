package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"regexp"
	"strings"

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
		tx.QueryRowContext(ctx, `SELECT count(*) FROM main.audit_log`).Scan(&head) != nil ||
		!inactiveCheck(ctx, tx, splitUsedSession, actor, head) {
		return ErrConflict
	}
	p, ok := splitLoginHistory(ctx, tx, actor, head, first)
	if !ok || !inactiveInventory(ctx, tx, "combined", p, splitPreview) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// CheckSplitUsedLocalTeams rechecks the used local profile's teams and any
// manual certificate against the original preview boundary, including after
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
		AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups)`
	if !ok || !inactiveCheck(ctx, tx, inventory, p.teams) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

const splitUsedSession = `SELECT EXISTS(SELECT 1 FROM main.sessions s
	JOIN main.audit_log e ON e.seq=?2 JOIN main.audit_log prev ON prev.seq=e.seq-1
	WHERE s.user_id=?1 AND s.active_tenant_id IS NULL
	AND typeof(s.created_ms)='integer' AND s.created_ms BETWEEN prev.ts_ms AND e.ts_ms
	AND typeof(s.expires_ms)='integer' AND s.expires_ms>e.ts_ms
	AND typeof(s.last_seen_ms)='integer' AND s.last_seen_ms>=s.created_ms AND s.last_seen_ms<s.expires_ms
	AND s.order_install_confirm=0 AND s.renewal_confirm=0 AND s.host_adoption_confirm=0)
	AND (SELECT count(*)=1 AND typeof(seq)='integer' AND seq=?2 FROM main.sqlite_sequence WHERE name='audit_log')`

type splitLocalProfile struct {
	h0, teams int
	manual    bool
}

// Keep the original H0=5 and H0=6 rules intact. A longer history must
// independently prove every extra event up to the exact approval boundary.
func splitOriginalProfile(ctx context.Context, tx *sql.Tx, role string) (splitLocalProfile, bool) {
	logins, ok := splitBootstrapLogins(ctx, tx, role)
	if !ok || logins == 0 {
		return splitLocalProfile{h0: 5}, ok
	}
	var actor string
	var head int
	if tx.QueryRowContext(ctx, `SELECT p.created_by, a.seq-1 FROM main.approvals p
		JOIN main.audit_log a ON a.action='approval.created' AND a.object_id=p.id
		JOIN main.audit_log e ON e.seq=a.seq-1
		WHERE a.seq=7 OR (a.seq>=9 AND typeof(a.ts_ms)='integer'
		AND e.ts_ms<=p.created_ms AND p.created_ms<=a.ts_ms
		AND a.prev_hash=e.hash AND typeof(a.hash)='text' AND a.hash<>'' AND a.hash<>e.hash)
		ORDER BY a.seq LIMIT 1`).Scan(&actor, &head) != nil {
		return splitLocalProfile{}, false
	}
	if head == 6 {
		return splitLocalProfile{h0: 6}, true
	}
	return splitLoginHistory(ctx, tx, actor, head, false)
}

// Each selected row must occupy the next sequence. Filtering out a malformed
// row therefore leaves a gap. Each profile separately binds the event
// details to the corresponding records in the same snapshot.
const splitUsedEventChecks = ` WHERE e.seq BETWEEN 6 AND ?2 AND e.actor=?1 COLLATE BINARY AND e.outcome='ok'
	AND typeof(e.ts_ms)='integer' AND typeof(b.ts_ms)='integer' AND e.ts_ms>=b.ts_ms AND b.ts_ms>0
	AND typeof(b.hash)='text' AND b.hash<>'' AND e.prev_hash=b.hash COLLATE BINARY
	AND typeof(e.hash)='text' AND e.hash<>b.hash AND length(e.hash)=64 AND instr(e.hash,char(0))=0
	AND e.hash NOT GLOB '*[^0-9a-f]*' AND e.hash<>hex(zeroblob(32))
	AND typeof(e.detail)='text' AND length(CAST(e.detail AS BLOB))<=32768`

const splitUsedEvents = `SELECT e.seq,e.action,e.object_id,e.detail,
	coalesce(t.name,''),coalesce(t.allowed_name_patterns,'')
	FROM main.audit_log e JOIN main.audit_log b ON b.seq=e.seq-1
	LEFT JOIN main.teams t ON e.action='team.create' AND e.object_id=t.id COLLATE BINARY
	LEFT JOIN main.team_member_sources m ON m.team_id=t.id AND m.source='local'
		AND m.principal=?1 COLLATE BINARY AND m.access='manage'` + splitUsedEventChecks + `
	AND ((e.action IN ('session.sign_in','session.sign_out') AND e.object_type='user' AND e.object_id=?1)
		OR (e.action='team.create' AND e.object_type='team' AND m.team_id IS NOT NULL
		AND typeof(t.id)='text' AND typeof(t.name)='text' AND length(CAST(t.name AS BLOB))<=64
		AND typeof(t.allowed_name_patterns)='text' AND length(CAST(t.allowed_name_patterns AS BLOB))<=26000))
	ORDER BY e.seq`

func splitLoginHistory(ctx context.Context, tx *sql.Tx, actor string, head int, first bool) (splitLocalProfile, bool) {
	if first && head != 6 || !first && head < 8 || head > math.MaxInt-7 || !splitAdminID(actor, "usr_") ||
		!inactiveCheck(ctx, tx, `SELECT count(*)=1 AND id=? FROM main.users`, actor) {
		return splitLocalProfile{}, false
	}
	if head == 11 {
		var manual bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=7 AND action='manual.csr.created')
			OR EXISTS(SELECT 1 FROM main.manual_certificate_requests)`).Scan(&manual) != nil {
			return splitLocalProfile{}, false
		}
		if manual {
			return splitLocalProfile{h0: head, manual: true}, splitUsedManual(ctx, tx, actor)
		}
	}
	rows, err := tx.QueryContext(ctx, splitUsedEvents, actor, head)
	if err != nil {
		return splitLocalProfile{}, false
	}
	defer rows.Close()
	seen := make(map[string]bool)
	last := 5
	signedIn := false
	for rows.Next() {
		var seq int
		var action, id, detail, name, patterns string
		if rows.Scan(&seq, &action, &id, &detail, &name, &patterns) != nil || seq != last+1 {
			return splitLocalProfile{}, false
		}
		switch action {
		case "session.sign_in":
			if signedIn || !splitLocalLoginDetail(detail) {
				return splitLocalProfile{}, false
			}
			signedIn = true
		case "session.sign_out":
			if !signedIn || detail != "{}" {
				return splitLocalProfile{}, false
			}
			signedIn = false
		case "team.create":
			if !signedIn || seq == head || seen[id] || !splitUsedTeam(actor, id, name, patterns, detail) {
				return splitLocalProfile{}, false
			}
			seen[id] = true
		default:
			return splitLocalProfile{}, false
		}
		last = seq
	}
	return splitLocalProfile{h0: head, teams: len(seen)}, last == head && signedIn && rows.Err() == nil && ctx.Err() == nil
}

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
