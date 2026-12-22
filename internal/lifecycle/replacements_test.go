package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"net/netip"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"ChangeDevicePort": authz.Manage, "MoveConsumer": authz.Manage, "ReplaceCertificateNames": authz.Manage})
}

func TestMoveConsumerChecksScopeAndKeepsApprovals(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	r.must(store.CreateUser(t.Context(), r.db.SQL(), store.User{ID: "usr_admin", Username: "admin", Role: "admin"}))
	ctx, q := t.Context(), r.db.SQL()
	r.s.Guard = &netguard.Guard{Resolver: checkedAnswer{netip.MustParseAddr("10.31.0.4")}}
	r.s.Environments.LabDevices.Direct = []netip.Prefix{netip.MustParsePrefix("10.31.0.4/32")}
	for _, p := range []store.ConnectionProfile{
		{ID: "next", Adapter: "test", Environment: "lab"},
		{ID: "wrong-kind", Adapter: "other", Environment: "lab"},
		{ID: "wrong-env", Adapter: "test", Environment: "staging"},
		{ID: "rejected", Adapter: "test", Environment: "lab", Status: store.StatusCredentialRejected},
	} {
		p.Name, p.Host, p.Port = p.ID, p.ID+".test", 443
		r.must(store.CreateConnectionProfile(ctx, q, p))
	}
	move := ConsumerMove{CurrentConnectionProfileID: "connection", Environment: "lab", OwnerTeamID: "team", ConnectionProfileID: "next"}
	admin := r.as(authz.Admin)
	scoped := r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage})
	if _, err := scoped.MoveConsumer(ctx, "cns", move); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team move: %v", err)
	}
	if _, err := scoped.ReplaceCertificateNames(ctx, "crt", "team", "copy", nil, nil); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team replacement: %v", err)
	}
	for _, target := range []string{"connection", "wrong-kind", "wrong-env", "next"} {
		bad := move
		bad.ConnectionProfileID = target
		if _, err := admin.MoveConsumer(ctx, "cns", bad); err == nil {
			t.Fatalf("accepted %s", target)
		}
	}
	r.must(r.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{"next", "rejected"} {
			if err := store.ReplaceConnectionTeamIDs(ctx, tx, id, []string{"team"}); err != nil {
				return err
			}
		}
		return nil
	}))
	bad := move
	bad.ConnectionProfileID = "rejected"
	if _, err := admin.MoveConsumer(ctx, "cns", bad); !errors.Is(err, ErrConflict) {
		t.Fatalf("rejected destination: %v", err)
	}
	bad = move
	bad.OwnerTeamID = ""
	if _, err := admin.MoveConsumer(ctx, "cns", bad); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale owner: %v", err)
	}
	r.s.RequestPolicy.Preauthorized = []RequestGrant{{ConsumerID: "cns"}}
	if _, err := admin.MoveConsumer(ctx, "cns", move); !errors.Is(err, ErrConflict) {
		t.Fatalf("preauthorized move: %v", err)
	}
	r.s.RequestPolicy.Preauthorized = nil
	_, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,objects,created_by,created_ms,expires_ms)
		VALUES('apr','single_use','active','pair','[{"type":"consumer","id":"cns"}]','u',0,?)`, store.Ms(r.clk.Now().Add(time.Hour)))
	r.must(err)
	if _, err := admin.MoveConsumer(ctx, "cns", move); !errors.Is(err, ErrConflict) {
		t.Fatalf("approved move: %v", err)
	}
	r.s.Environments.LabDevices.Direct = nil
	if _, err := admin.MoveConsumer(ctx, "cns", move); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("withdrawn address on move: %v", err)
	}
	move.ReplacementName = "new target"
	if _, err := admin.MoveConsumer(ctx, "cns", move); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("withdrawn address on replacement: %v", err)
	}
	r.s.Environments.LabDevices.Direct = []netip.Prefix{netip.MustParsePrefix("10.31.0.4/32")}
	out, err := admin.MoveConsumer(ctx, "cns", move)
	r.must(err)
	r.named("mistake")
	if out.ID == "cns" || !out.Paused || out.OwnerTeamID != "team" || out.ConnectionProfileID != "next" {
		t.Fatalf("wrong replacement: %+v", out)
	}
	for _, id := range []string{"cns", out.ID} {
		u, err := store.GetConsumerUse(ctx, q, id, r.clk.Now())
		r.must(err)
		if (id == "cns" && u.LiveApprovals != 1) || (id == out.ID && u.InUse()) {
			t.Fatalf("approval scope changed for %s: %+v", id, u)
		}
	}
}

func TestCertificateReplacementKeepsTeamPolicyAndRenewalSettings(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	r.must(store.CreateUser(t.Context(), r.db.SQL(), store.User{ID: "usr_admin", Username: "admin", Role: "admin"}))
	ctx, q := t.Context(), r.db.SQL()
	r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Source: store.CASourceADCS, Environment: "lab"}))
	r.must(store.UpdateTeam(ctx, q, store.Team{ID: "team", Name: "team", AllowedNamePatterns: []string{"*.example.test"}}))
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "before", CAProfileID: "ca", Names: []string{"old.example.test"}, OwnerTeamID: "team", KeyPolicy: "ecdsa-p256", Environment: "lab", RenewBeforeDays: 15}))
	admin := r.as(authz.Admin)
	replace := func(ctx context.Context, name string) (store.Certificate, error) {
		return admin.ReplaceCertificateNames(ctx, "cert", "team", "after", []string{name}, nil)
	}
	if _, err := replace(ctx, "new.example.test"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ungranted issuer: %v", err)
	}
	r.must(r.db.Tx(ctx, func(tx *sql.Tx) error {
		return store.ReplaceTeamProfileAccess(ctx, tx, "team", store.TeamProfiles{CA: []string{"ca"}})
	}))
	for _, n := range []string{"new.other.test", "OLD.example.test.", "invalid"} {
		if _, err := replace(ctx, n); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted %q: %v", n, err)
		}
	}
	c, err := replace(ctx, "NEW.example.test.")
	r.must(err)
	if c.ID == "cert" || c.OwnerTeamID != "team" || !c.Paused || c.Names[0] != "new.example.test" || c.RenewBeforeDays != 15 {
		t.Fatalf("wrong replacement: %+v", c)
	}
}
