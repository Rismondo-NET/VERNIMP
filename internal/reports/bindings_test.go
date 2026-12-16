package reports

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCountBindingsCountsPausedConsumersWithinVisibleBindings(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "reports.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	q := db.SQL()
	for _, stmt := range []string{
		`INSERT INTO teams (id, name) VALUES ('team-a', 'Team A'), ('team-b', 'Team B')`,
		`INSERT INTO ca_profiles (id, name, directory_url, environment, created_ms) VALUES ('ca', 'Lab CA', 'https://ca.invalid/dir', 'lab', 1)`,
		`INSERT INTO connection_profiles (id, name, adapter, host, port, environment, created_ms) VALUES ('conn', 'Device', 'test', 'device.invalid', 443, 'lab', 1)`,
		`INSERT INTO certificates (id, name, names, ca_profile_id, key_policy, environment, created_ms, owner_team_id)
			VALUES ('cert', 'Cert', '["a.example"]', 'ca', 'ecdsa-p256', 'lab', 1, 'team-a')`,
		`INSERT INTO consumers (id, name, adapter, connection_profile_id, environment, paused, created_ms, owner_team_id) VALUES
			('active-a', 'Active A', 'test', 'conn', 'lab', 0, 1, 'team-a'),
			('paused-a', 'Paused A', 'test', 'conn', 'lab', 1, 1, 'team-a'),
			('paused-b', 'Paused B', 'test', 'conn', 'lab', 1, 1, 'team-b')`,
		`INSERT INTO bindings (id, consumer_id, connection_profile_id, certificate_id, kind, params, created_ms) VALUES
			('b1', 'active-a', 'conn', 'cert', 'place', '{"n":1}', 1),
			('b2', 'paused-a', 'conn', 'cert', 'place', '{"n":2}', 1),
			('b3', 'paused-a', 'conn', 'cert', 'place', '{"n":3}', 1),
			('b4', 'paused-b', 'conn', 'cert', 'place', '{"n":4}', 1)`,
	} {
		if _, err := q.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	for _, tt := range []struct {
		name               string
		ctx                context.Context
		ids                []string
		total, paused, not int
	}{
		{"unscoped", ctx, []string{"b1", "b2", "b3", "b4"}, 4, 3, 4},
		{"team A", authz.WithReadScope(ctx, authz.Scope{Teams: []store.TeamGrant{{TeamID: "team-a", Access: authz.TeamRead}}}),
			[]string{"b1", "b2", "b3"}, 3, 2, 3},
		{"team B only", authz.WithReadScope(ctx, authz.Scope{Teams: []store.TeamGrant{{TeamID: "team-b", Access: authz.TeamRead}}}),
			nil, 0, 0, 0},
		{"both teams", authz.WithReadScope(ctx, authz.Scope{Teams: []store.TeamGrant{
			{TeamID: "team-a", Access: authz.TeamRead}, {TeamID: "team-b", Access: authz.TeamRead}}}),
			[]string{"b1", "b2", "b3", "b4"}, 4, 3, 4},
	} {
		var ids []string
		counts, err := CountBindings(tt.ctx, q, "cert", "", &ids, nil)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !slices.Equal(ids, tt.ids) || counts.Total != tt.total || counts.Paused != tt.paused || counts.NotVerified != tt.not {
			t.Errorf("%s: ids %v, counts %+v; want ids %v, total %d, paused %d, not verified %d",
				tt.name, ids, counts, tt.ids, tt.total, tt.paused, tt.not)
		}
	}

	if _, err := q.ExecContext(ctx, `UPDATE consumers SET paused=0 WHERE id='paused-a'`); err != nil {
		t.Fatal(err)
	}
	counts, err := CountBindings(ctx, q, "cert", "", nil, nil)
	if err != nil || counts.Total != 4 || counts.Paused != 1 {
		t.Fatalf("after resuming a consumer: %+v, %v", counts, err)
	}
}
