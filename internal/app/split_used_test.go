package app

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Start with actual local use, not a synthetic audit suffix or a restored
// session. The last login that confirms the conversion happens offline.
func usedLocalSite(t *testing.T) (*site, string) {
	t.Helper()
	ctx := t.Context()
	password := store.NewID("test")
	s := prepareRegisterSite(t, password).copySite(t)
	a := s.open()
	secret := vault.SecretString(password)
	defer secret.Zero()
	for i := range 3 {
		session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
		splitCheck(t, err)
		if i == 1 {
			actor := lifecycle.Actor{ID: session.User.ID, Role: authz.Admin}
			_, err := a.Service.As(actor).SaveTeam(ctx, lifecycle.TeamConfig{
				Team:          store.Team{Name: "Fixture QA", AllowedNamePatterns: []string{"*.example.test"}},
				MemberSources: []store.TeamMemberSource{{Source: "local", Principal: actor.ID, Access: authz.TeamManage}},
				Profiles:      store.TeamProfiles{CA: []string{}, DNS: []string{}, Connections: []string{}},
			})
			splitCheck(t, err)
		}
		splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
	}
	splitCheck(t, a.Close())
	return s, password
}

type usedLocalInput struct {
	Directory, Password, Installation, Admin string
	NowMS                                    int64
}

func TestSplitUsedInstallation(t *testing.T) {
	const test = "TestSplitUsedInstallation"
	ctx := t.Context()
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == "existing" {
		var in usedLocalInput
		splitCheck(t, json.NewDecoder(os.Stdin).Decode(&in))
		s := newSite(t)
		s.cfg = siteConfig(in.Directory)
		s.clk = clock.NewFake(time.UnixMilli(in.NowMS))
		seed := registerSite{initializedSiteSeed: s.closedSeed(), installation: in.Installation, adminID: in.Admin, usedLocal: true}
		secret := vault.SecretString(in.Password)
		defer secret.Zero()
		seed.exercise(t, "exitAfter", "coordinator", secret)
		t.Fatal("existing coordinator returned")
	}
	t.Parallel()
	source, password := usedLocalSite(t)
	db, err := store.OpenReadOnly(ctx, source.cfg.Database)
	splitCheck(t, err)
	id, _, err := store.GetInstance(ctx, db.SQL())
	splitCheck(t, err)
	admin, err := store.GetUserByName(ctx, db.SQL(), "admin")
	splitCheck(t, err)
	teams, err := store.ListTeams(ctx, db.SQL())
	splitCheck(t, err)
	if len(teams) != 1 {
		t.Fatal("missing source team")
	}
	before, err := audit.New(db, source.clk).Head(ctx)
	splitCheck(t, err)
	splitCheck(t, db.Close())
	if before.Seq != 12 {
		t.Fatal("missing prior history")
	}
	seed := registerSite{initializedSiteSeed: source.closedSeed(), installation: id, adminID: admin.ID, usedLocal: true}
	confirmation := vault.SecretString(password)
	defer confirmation.Zero()
	for _, scenario := range []string{"previewTeamDrift", "teamDrift", "snapshotTeamDrift"} {
		seed.exercise(t, scenario, "", confirmation)
	}
	slot := filepath.Join(t.TempDir(), "first")
	splitCheck(t, os.Mkdir(slot, 0700))
	input := usedLocalInput{source.dir, password, id, admin.ID, source.clk.Now().UnixMilli()}
	var storage splitRuntimeStore
	cfg := runSplitChild(t, test, "existing", input, 87, func(cfg restartConfig) bool {
		if cfg.Installation != id || !cfg.beforeCommit(t) {
			return false
		}
		storage = newRuntimeStore(t, cfg.paths())
		return storage.retainFirstStart(ctx, slot, cfg.First) == nil
	})
	s := newSite(t)
	config := s.cfg
	config.Database, config.KEKFile = cfg.Original, cfg.KeyFile
	opt := constructionOptions(s)
	opt.Clock = clock.NewFake(time.UnixMilli(cfg.NowMS).Add(24 * time.Hour))
	opt.Version, opt.Split = "0.1.37", true
	launch := tenantLaunchForTest(storage, opt.Version)
	launch.First = slot
	a, err := launch.open(ctx, config, opt)
	splitCheck(t, err)
	defer func() {
		if a != nil {
			splitCheck(t, a.Close())
		}
	}()
	verify := func() {
		t.Helper()
		if len(a.splitCells) != 1 || a.InstanceID(ctx) != id {
			t.Fatal("missing original tenant")
		}
		cell := a.splitCells[0]
		splitCheck(t, cell.Audit.CheckAnchor(ctx, before.Seq, before.Hash))
		secret := vault.SecretString(password)
		defer secret.Zero()
		session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
		splitCheck(t, err)
		if session.User.ID != admin.ID || !session.PlatformAdmin || session.ActiveTenantID != string(cell.ID) {
			t.Fatal("lost original admin")
		}
		got, err := store.ListTeams(ctx, cell.DB.SQL())
		splitCheck(t, err)
		if len(got) != 1 || got[0].ID != teams[0].ID || got[0].Name != teams[0].Name || len(got[0].AllowedNamePatterns) != 1 || got[0].AllowedNamePatterns[0] != "*.example.test" {
			t.Fatal("team projection drift")
		}
		grants, err := store.TeamGrants(ctx, cell.DB.SQL(), session.User)
		splitCheck(t, err)
		if len(grants) != 1 || grants[0].TeamID != teams[0].ID || grants[0].Access != authz.TeamManage {
			t.Fatal("team access drift")
		}
		var clean bool
		splitCheck(t, a.DB.SQL().QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM teams) AND NOT EXISTS(SELECT 1 FROM team_member_sources)").Scan(&clean))
		if !clean {
			t.Fatal("tenant team copied to platform")
		}
		splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
	}
	verify()
	stop, err := storage.stop(ctx, a)
	splitCheck(t, err)
	splitCheck(t, launch.CheckStop(ctx, config, opt.Clock, stop.digest()))
	opt.initial = nil
	a, err = storage.start(ctx, config, opt, stop.digest())
	splitCheck(t, err)
	verify()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	defer listener.Close()
	if got, reload, err := storage.serve(ctx, nil, opt, listener); got != [32]byte{} || reload ||
		!errors.Is(err, tenancy.ErrUnavailable) || !errors.Is(listener.Close(), net.ErrClosed) {
		t.Fatal("refusal did not close the supplied listener")
	}
	// No request can reach this closed socket. Only the test can establish
	// this and release the fixture safely after a failed serve.
	owner, pair := a, a.initialPair
	a = nil
	defer func() { splitCheck(t, owner.release()) }()
	probe := &splitListener{Listener: listener, started: make(chan struct{})}
	if got, reload, err := storage.serve(ctx, owner, opt, probe); got != [32]byte{} || reload ||
		!errors.Is(err, tenancy.ErrUnavailable) || owner.initialPair != pair || owner.DB.SQL().PingContext(ctx) != nil {
		t.Fatal("listener failure released the runtime or returned a stop confirmation")
	}
	select {
	case <-probe.started:
	default:
		t.Fatal("listener failure did not reach accept")
	}
	slotState, dir, err := storage.open(ctx)
	splitCheck(t, err)
	defer slotState.Key.Zero()
	splitCheck(t, dir.Close())
	splitCheck(t, slotState.CheckPrevious(ctx, stop.digest()))
}
