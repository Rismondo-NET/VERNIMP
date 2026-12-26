package e2e_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Neither a tenant's read-only catalogue nor a restore's blanket revocation
// reveals what permissions survived on disk. Check every token by ID.
func checkStoredMCPPermissions(t *testing.T, before *sql.DB) func(*sql.DB) {
	t.Helper()
	type permissions struct {
		owner, role, teams string
		scopes             []string
	}
	read := func(db *sql.DB) map[string]permissions {
		t.Helper()
		rows, err := db.QueryContext(t.Context(), "SELECT id, user_id, global_role, team_grants, scopes FROM mcp_tokens")
		cellOK(t, err)
		defer rows.Close()
		out := map[string]permissions{}
		for rows.Next() {
			var id, scopes string
			var p permissions
			cellOK(t, rows.Scan(&id, &p.owner, &p.role, &p.teams, &scopes))
			cellOK(t, json.Unmarshal([]byte(scopes), &p.scopes))
			if len(p.scopes) == 0 {
				t.Fatal("expected explicit permissions or the legacy marker")
			}
			out[id] = p
		}
		cellOK(t, rows.Err())
		return out
	}
	want := read(before)
	return func(db *sql.DB) {
		t.Helper()
		got := read(db)
		if len(got) != len(want) || len(want) == 0 {
			t.Errorf("stored tokens: %d, want %d", len(got), len(want))
		}
		for id, was := range want {
			now, ok := got[id]
			if !ok || now.owner != was.owner || now.role != was.role || now.teams != was.teams {
				t.Errorf("token %s lost its owner, role or team grants", id)
			}
			if !slices.Equal(now.scopes, was.scopes) {
				t.Errorf("token %s permissions %v, want %v", id, now.scopes, was.scopes)
			}
		}
	}
}

// mcpAnswers is what the program behind one token sees: the tools it is
// offered and, for each tool of the release before permissions, the refusal or
// the fields of the answer.
type mcpAnswers struct {
	Tools  []string            `json:"tools"`
	Codes  map[string]string   `json:"codes"`
	Fields map[string][]string `json:"fields"`
}

// askAll calls every tool of that release. ask returns the body of one answer.
func askAll(t *testing.T, ask func(method string, params any) []byte, certificate, consumer, job string) mcpAnswers {
	t.Helper()
	got := mcpAnswers{Codes: map[string]string{}, Fields: map[string][]string{}}
	var list struct {
		Result struct{ Tools []struct{ Name string } }
	}
	cellOK(t, json.Unmarshal(ask("tools/list", nil), &list))
	for _, tool := range list.Result.Tools {
		got.Tools = append(got.Tools, tool.Name)
	}
	for tool, args := range map[string]map[string]any{
		"list_certificates": {}, "get_certificate": {"id": certificate}, "list_consumers": {}, "get_consumer": {"id": consumer},
		"list_hosts": {}, "list_alerts": {}, "list_jobs": {}, "get_job": {"id": job}, "retry_job": {"id": job},
		"deliver": {"consumerId": consumer, "certificateId": certificate}, "renew_certificate": {"certificateId": certificate},
		"add_host": {"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"},
	} {
		var reply struct {
			Error  *struct{ Code int }
			Result struct {
				StructuredContent map[string]any
				IsError           bool
			}
		}
		cellOK(t, json.Unmarshal(ask("tools/call", map[string]any{"name": tool, "arguments": args}), &reply))
		switch out := reply.Result.StructuredContent; {
		case reply.Error != nil:
			got.Codes[tool] = fmt.Sprintf("error %d", reply.Error.Code)
		case reply.Result.IsError:
			got.Codes[tool], _ = out["code"].(string)
			if got.Codes[tool] == "" {
				t.Fatalf("%s: refusal without a code", tool)
			}
		default:
			if out == nil {
				t.Fatalf("%s: missing tool result", tool)
			}
			got.Codes[tool] = ""
			names := map[string]bool{}
			fieldNames("", out, names)
			for name := range names {
				got.Fields[tool] = append(got.Fields[tool], name)
			}
			slices.Sort(got.Fields[tool])
		}
	}
	return got
}

// asBefore compares with what the release before permissions answered to the
// same person in the same place. New fields may join.
func asBefore(t *testing.T, place, person string, got mcpAnswers) {
	t.Helper()
	raw, err := os.ReadFile("testdata/mcp-before-scopes-tenants.json")
	cellOK(t, err)
	var recorded map[string]map[string]mcpAnswers
	cellOK(t, json.Unmarshal(raw, &recorded))
	before := recorded[place][person]
	if len(before.Tools) == 0 || !slices.Equal(got.Tools, before.Tools) {
		t.Errorf("%s, %s: listed tools %v, before %v", place, person, got.Tools, before.Tools)
	}
	for tool, code := range before.Codes {
		if actual, ok := got.Codes[tool]; !ok || actual != code {
			t.Errorf("%s, %s, %s: code %q, before %q", place, person, tool, got.Codes[tool], code)
		}
		for _, name := range before.Fields[tool] {
			if !slices.Contains(got.Fields[tool], name) {
				t.Errorf("%s, %s: %s lost the field %s", place, person, tool, name)
			}
		}
	}
}

// A tenant from the release before permissions is migrated with its tokens.
// Every one of them does what it did.
func TestMCPTokensFromBeforeScopesInATenant(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	admin := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, w, a, admin)
	proof := map[string]any{"ownPassword": adminPassword}
	admin.must(t, 200, "PUT", "/api/v1/settings/mcp", joined(map[string]any{"enabled": true}, proof))
	job, _ := admin.must(t, 202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)["jobId"].(string)

	people := map[string]cellClient{"administrator": admin}
	for name, role := range map[string]authz.Role{"operator": authz.Operator, "viewer": authz.Viewer, "team member": authz.Scoped} {
		people[name] = s.person(name, map[string]authz.Role{"alpha": role}, "alpha")
	}
	team := id(w, admin.must(t, 201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering",
		"memberSources": []map[string]any{{"source": "local", "principal": s.userID("team member"), "access": "read"}}}))
	for _, path := range []string{"/api/v1/certificates/" + w.certID, "/api/v1/consumers/" + w.consumerID} {
		s.want(admin, 204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	}
	tokens := map[string]string{}
	for name, c := range people {
		tokens[name], _ = c.must(t, 201, "POST", "/api/v1/mcp/tokens", joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof))["token"].(string)
	}
	cellOK(t, s.a.Close())
	path := filepath.Join(w.dir, "vernimp.db")
	older, err := store.OpenExisting(w.ctx, path)
	cellOK(t, err)
	_, err = older.SQL().ExecContext(w.ctx, `ALTER TABLE mcp_tokens DROP COLUMN scopes; DELETE FROM schema_migrations WHERE version=158`)
	cellOK(t, err)
	cellOK(t, older.Close())
	migrated, err := store.Open(w.ctx, path)
	cellOK(t, err)
	cellOK(t, migrated.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)

	for name, token := range tokens {
		asBefore(t, "migrated tenant", name, askAll(t, func(method string, params any) []byte {
			status, body := (cellClient{handler: s.a.API.Handler()}).bearerBody(t, token, mcpRPC(method, "before", params))
			if status != 200 {
				t.Fatalf("%s: %d", name, status)
			}
			return []byte(body)
		}, w.certID, w.consumerID, job))
	}
}

// An installation with such tokens is split, and its tenant gets a database of
// its own. The tokens read there what they could read in a tenant before.
func TestMCPTokensFromBeforeScopesAfterASplit(t *testing.T) {
	t.Parallel()
	s, closeCombined := newReleaseSite(t)
	admin := s.local("admin", adminPassword)
	setMCP(admin, true)
	ca := id(s.world, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Service CA", "environment": "lab"}))
	cert := id(s.world, admin.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Service", "caProfileId": ca, "names": []string{"service.lab.example.test"},
		"environment": "lab", "keyPolicy": "ecdsa-p256"}))
	job, _ := admin.must(202, "POST", releasePath+cert+"/issue", nil)["jobId"].(string)
	s.wait("the certificate is issued", func() bool { return len(versionsOf(admin, cert)) == 1 }, s.logs)
	tokens := map[string]string{}
	for person, role := range map[string]string{"administrator": "admin", "operator": "operator", "viewer": "viewer", "team member": "scoped"} {
		user := id(s.world, admin.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "older-" + role, "password": userPassword, "role": role})))
		if role == "scoped" {
			team := id(s.world, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering",
				"memberSources": []map[string]any{{"source": "local", "principal": user, "access": "read"}}}))
			admin.must(204, "PUT", releasePath+cert+"/owner-team", map[string]any{"teamId": team})
		}
		token, tokenID := createMCPToken(t, admin, map[string]any{"userId": user})
		mcpBeforeScopes(s.world, tokenID)
		tokens[person] = token
	}
	// Deliberately different subsets, including actions hidden in a tenant.
	createMCPToken(t, admin, map[string]any{"scopes": []string{"work:read", "certificates:renew"}})
	createMCPToken(t, admin, map[string]any{"scopes": []string{"systems:read", "work:retry"}})
	check := checkStoredMCPPermissions(t, s.app.DB.SQL())
	s.signOut(admin)
	closeCombined()
	s.convert()
	server := s.start()
	for person, token := range tokens {
		asBefore(t, "after a split", person, askAll(t, func(method string, params any) []byte {
			status, _, body := mcpRequest(t, s.browser(), "POST", token, mcpRPC(method, "before", params), nil)
			if status != 200 {
				t.Fatalf("%s: %d %s", person, status, body)
			}
			return body
		}, cert, "missing", job))
	}
	s.stop(server)
	db, err := store.OpenExisting(s.ctx, s.cfg.Database)
	cellOK(t, err)
	defer func() { cellOK(t, db.Close()) }()
	check(db.SQL())
}
