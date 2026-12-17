package httpapi

import (
	"context"
	"database/sql"
	"fmt"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// countingQuerier counts the statements sent to the database.
type countingQuerier struct {
	store.Querier
	n atomic.Int64
}

func (q *countingQuerier) ExecContext(ctx context.Context, s string, args ...any) (sql.Result, error) {
	q.n.Add(1)
	return q.Querier.ExecContext(ctx, s, args...)
}

func (q *countingQuerier) QueryContext(ctx context.Context, s string, args ...any) (*sql.Rows, error) {
	q.n.Add(1)
	return q.Querier.QueryContext(ctx, s, args...)
}

func (q *countingQuerier) QueryRowContext(ctx context.Context, s string, args ...any) *sql.Row {
	q.n.Add(1)
	return q.Querier.QueryRowContext(ctx, s, args...)
}

// addApprovals stores n invented approvals after those already there. Every
// third one names a certificate of team b, the others one of team a.
func addApprovals(t *testing.T, s *Server, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		cert := []string{"0", "2", "1"}[i%3]
		state, action := []string{"active", "used", "revoked"}[i%3], []string{"issue", "initialize_binding", "certificate_delete"}[i%3]
		objects := fmt.Sprintf(`[{"type":"certificate","id":%q}]`, cert)
		if i%4 == 0 {
			objects = fmt.Sprintf(`[{"type":"certificate","id":%q},{"type":"consumer","id":%q},{"type":"version","id":"%s-1"}]`, cert, cert, cert)
		}
		if _, err := s.db().ExecContext(t.Context(), `INSERT INTO approvals
			(id,kind,state,action,objects,created_by,created_ms,expires_ms,reason,used_by,used_ms) VALUES (?,'single_use',?,?,?,'operator',?,?,'','',0)`,
			fmt.Sprintf("apv_%03d", i), state, action, objects, 1000+i%5, 9_000_000_000_000); err != nil {
			t.Fatal(err)
		}
	}
}

func approvalSearchCall(ctx context.Context, user store.User) *call {
	return &call{r: httptest.NewRequestWithContext(ctx, "GET", "/api/v1/search?q=apv_", nil), user: user}
}

func TestSearchReadsRecentApprovalsInOneStatement(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock}
	q, err := parseSearch("apv_")
	if err != nil {
		t.Fatal(err)
	}
	global := store.User{Role: string(authz.Viewer)}
	statements := func(t *testing.T) (int64, []searchResult) {
		t.Helper()
		db := &countingQuerier{Querier: s.db()}
		out, err := s.searchApprovalsIn(approvalSearchCall(t.Context(), global), q, db)
		if err != nil {
			t.Fatal(err)
		}
		return db.n.Load(), out
	}

	addApprovals(t, s, 0, 3)
	few, results := statements(t)
	if len(results) != 3 {
		t.Fatalf("found %d of 3 approvals", len(results))
	}
	addApprovals(t, s, 3, 57)
	many, results := statements(t)
	if len(results) != 60 {
		t.Fatalf("found %d of 60 approvals", len(results))
	}
	if few != many || many > 2 {
		t.Fatalf("searching 3 approvals took %d statements, 60 took %d", few, many)
	}

	// The batch read gives what reading each approval by itself gave, in the
	// same order: newest stored first, bounded by SearchRecent.
	addApprovals(t, s, 60, store.SearchRecent)
	recent, err := approval.Recent(t.Context(), s.db(), store.SearchRecent)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.db().QueryContext(t.Context(), `SELECT id FROM approvals ORDER BY rowid DESC LIMIT ?`, store.SearchRecent)
	if err != nil {
		t.Fatal(err)
	}
	var one []approval.Approval
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		a, err := s.Service.Approvals.Get(t.Context(), s.db(), id)
		if err != nil {
			t.Fatal(err)
		}
		one = append(one, a)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if len(recent) != store.SearchRecent || !reflect.DeepEqual(recent, one) {
		t.Fatalf("batch read %d approvals that differ from %d read one by one", len(recent), len(one))
	}
	if recent[0].ID != fmt.Sprintf("apv_%03d", 60+store.SearchRecent-1) {
		t.Fatalf("newest approval first: got %s", recent[0].ID)
	}
}

func TestSearchApprovalsKeepTheTeamScope(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock}
	addApprovals(t, s, 0, 12)
	q, err := parseSearch("apv_")
	if err != nil {
		t.Fatal(err)
	}
	ids := func(ctx context.Context, user store.User) []string {
		t.Helper()
		out, err := s.searchApprovals(approvalSearchCall(ctx, user), q)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range out {
			ids = append(ids, r.ID)
		}
		slices.Sort(ids)
		return ids
	}
	if all := ids(t.Context(), store.User{Role: string(authz.Viewer)}); len(all) != 12 {
		t.Fatalf("a global reader found %v", all)
	}
	team := store.User{Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}}
	ctx := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: team.TeamGrants})
	got := ids(ctx, team)
	// Certificates 0 and 2 belong to team a, certificate 1 to team b.
	var want []string
	for i := range 12 {
		if i%3 != 2 {
			want = append(want, fmt.Sprintf("apv_%03d", i))
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("team a found %v, want %v", got, want)
	}
}

// Search lists archived certificates only to whoever the certificate list
// shows them to: an administrator in the console, not an MCP token.
func TestSearchHidesArchivedCertificatesFromMCP(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	if _, err := s.db().ExecContext(t.Context(), `UPDATE certificates SET archived=1, paused=1 WHERE id='0'`); err != nil {
		t.Fatal(err)
	}
	admin := store.User{Role: string(authz.Admin)}
	has := func(ctx context.Context, user store.User) bool {
		t.Helper()
		certs, err := s.visibleCertificates(approvalSearchCall(ctx, user))
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(certs, func(c store.Certificate) bool { return c.ID == "0" })
	}
	if !has(t.Context(), admin) {
		t.Fatal("the console administrator does not find the archived certificate")
	}
	if has(approval.WithMCPToken(t.Context(), "mcp_invented", string(authz.Admin)), admin) {
		t.Fatal("an MCP token found the archived certificate")
	}
	if has(t.Context(), store.User{Role: string(authz.Operator)}) {
		t.Fatal("an operator found the archived certificate")
	}
}

// Search keeps the approvals in the order it read them, newest stored first,
// and reads only the newest SearchRecent: a team-scoped reader gets the
// visible ones among those, in the same order, with nothing older backfilled.
func TestSearchApprovalsKeepTheirOrderAcrossTheCutoff(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock}
	const older = 6 // stored first, then pushed past the cutoff
	addApprovals(t, s, 0, older+store.SearchRecent-3)
	insert := func(id, kind, action, objects, certificate string) {
		t.Helper()
		if _, err := s.db().ExecContext(t.Context(), `INSERT INTO approvals
			(id,kind,state,action,objects,certificate_id,created_by,created_ms,expires_ms,reason,used_by,used_ms) VALUES (?,?,'active',?,?,?,'operator',1,9000000000000,'','',0)`,
			id, kind, action, objects, certificate); err != nil {
			t.Fatal(err)
		}
	}
	// A standing approval of team a's certificate 0, and a single-use one that
	// names team a's certificate and team b's consumer, among the newest.
	insert("apv_standing", "standing", "", `{"scope":"invented","confirmedBy":"","pairingCheck":""}`, "0")
	insert("apv_mixed", "single_use", "issue", `[{"type":"certificate","id":"0"},{"type":"consumer","id":"1"}]`, "")
	addApprovals(t, s, older+store.SearchRecent-3, 1)

	// Stored order, oldest first; the search answers the newest 500, newest first.
	var stored []string
	for i := range older + store.SearchRecent - 3 {
		stored = append(stored, fmt.Sprintf("apv_%03d", i))
	}
	stored = append(stored, "apv_standing", "apv_mixed", fmt.Sprintf("apv_%03d", older+store.SearchRecent-3))
	slices.Reverse(stored)
	recent := stored[:store.SearchRecent]
	if cut := stored[store.SearchRecent:]; len(cut) != older || cut[0] != "apv_005" {
		t.Fatalf("fixture: past the cutoff %v", cut)
	}
	q, err := parseSearch("apv_")
	if err != nil {
		t.Fatal(err)
	}
	found := func(ctx context.Context, user store.User) []string {
		t.Helper()
		out, err := s.searchApprovals(approvalSearchCall(ctx, user), q)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range out {
			ids = append(ids, r.ID)
		}
		return ids
	}
	if got := found(t.Context(), store.User{Role: string(authz.Viewer)}); !slices.Equal(got, recent) {
		t.Fatalf("a global reader found %d approvals starting %v, want %d starting %v", len(got), got[:min(3, len(got))], len(recent), recent[:3])
	}
	team := store.User{Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}}
	ctx := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: team.TeamGrants})
	// Every third generated approval names team b's certificate 1; the mixed
	// one needs both teams.
	want := slices.DeleteFunc(slices.Clone(recent), func(id string) bool {
		var i int
		if _, err := fmt.Sscanf(id, "apv_%d", &i); err == nil {
			return i%3 == 2
		}
		return id == "apv_mixed"
	})
	if got := found(ctx, team); !slices.Equal(got, want) || !slices.Contains(got, "apv_standing") {
		t.Fatalf("team a found %d approvals starting %v, want %d starting %v", len(got), got[:min(3, len(got))], len(want), want[:3])
	}
}
