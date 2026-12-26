package lifecycle

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// An adoption request from a network in no environment waits as unassigned.
// Once one environment lists its address, the computer belongs there as if it
// arrived now: it is listed so, and the preview asks for what a computer of
// that environment needs. A choice made before the change is refused by the
// preview and the confirmation with the same reason. Nothing is written.
func TestAWaitingComputerFollowsTheDeviceAddresses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "adopt.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	aud := audit.New(db, clk)
	s := &Service{DB: db, Clock: clk, Audit: aud, Workers: &workerchan.Channel{DB: db, Audit: aud, Clock: clk},
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud}}
	list := func(entries ...string) netguard.AddressList {
		t.Helper()
		devices, err := netguard.ParseAddressList(entries)
		if err != nil {
			t.Fatal(err)
		}
		return devices
	}
	environments := func(lab ...string) authz.Environments {
		t.Helper()
		envs, err := authz.Environments{LabDevices: list(lab...)}.Validated()
		if err != nil {
			t.Fatal(err)
		}
		return envs
	}
	s.Workers.CheckAddress = func(environment, address string) error {
		return s.Environments.AgentPolicy(environment).Check(address, netip.MustParseAddr(address))
	}
	s.Environments = environments("10.10.0.0/16")
	fp := strings.Repeat("ef", 32)
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,enrollment_method,environment_unassigned)
		VALUES('wh_unassigned','dc09.example.test','10.99.0.7','production',?,'pending',?,x'01','adoption',1)`, fp, store.Ms(clk.Now())); err != nil {
		t.Fatal(err)
	}
	question := ApprovalQuestion{Action: approval.ActionConfirmWorker, WorkerHostID: "wh_unassigned", AdoptionEnvironment: store.EnvLab}
	admin := s.As(Actor{ID: "admin", Role: authz.Admin})

	// Still in no environment: the preview takes the choice.
	sc, err := s.ScopeOf(ctx, question)
	if err != nil || sc.AdoptionEnvironment != store.EnvLab || !sc.RequireSingleUse {
		t.Fatalf("preview from an unassigned network: %+v, %v", sc, err)
	}

	// The lab network now holds the address: the list and the computer say lab.
	s.Environments = environments("10.10.0.0/16", "10.99.0.0/24")
	hosts, err := admin.ListWorkerHosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Unassigned || hosts[0].Environment != store.EnvLab {
		t.Fatalf("listed: %+v, %v", hosts, err)
	}
	if h, err := admin.GetWorkerHost(ctx, "wh_unassigned"); err != nil || h.Unassigned || h.Environment != store.EnvLab {
		t.Fatalf("read: %+v, %v", h, err)
	}
	// Lab needs no approval, whatever is still recorded; a choice of lab from
	// before the change is the same answer.
	for _, env := range []string{"", store.EnvLab} {
		q := question
		q.AdoptionEnvironment = env
		sc, err := s.ScopeOf(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if need, err := s.Approvals.Need(ctx, db.SQL(), sc); err != nil || need.Required != "none" {
			t.Fatalf("preview for %q in lab: %+v, %v", env, need, err)
		}
	}
	// Another choice is refused, by both with the same words.
	q := question
	q.AdoptionEnvironment = store.EnvStaging
	_, previewErr := s.ScopeOf(ctx, q)
	_, confirmErr := admin.AdoptWorkerHost(ctx, "wh_unassigned", fp, store.EnvStaging)
	for name, err := range map[string]error{"preview": previewErr, "confirmation": confirmErr} {
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "10.99.0.7 of the computer now belongs to the lab device addresses") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if previewErr.Error() != confirmErr.Error() {
		t.Fatalf("the preview says %q, the confirmation %q", previewErr, confirmErr)
	}

	// Production lists it: an approval that names the computer is needed.
	envs, err := authz.Environments{ProductionDevices: list("10.99.0.0/24")}.Validated()
	if err != nil {
		t.Fatal(err)
	}
	s.Environments = envs
	q.AdoptionEnvironment = ""
	if sc, err = s.ScopeOf(ctx, q); err != nil {
		t.Fatal(err)
	}
	if need, err := s.Approvals.Need(ctx, db.SQL(), sc); err != nil || need.Required != "single_use" || !need.Production {
		t.Fatalf("preview in production: %+v, %v", need, err)
	}

	// Two environments list it: nobody can choose, and the reason names both.
	s.Workers.CheckAddress = func(environment, _ string) error {
		if environment == store.EnvStaging {
			return errors.New("not listed")
		}
		return nil
	}
	for _, env := range []string{store.EnvLab, store.EnvProduction} {
		q.AdoptionEnvironment = env
		_, previewErr := s.ScopeOf(ctx, q)
		_, confirmErr := admin.AdoptWorkerHost(ctx, "wh_unassigned", fp, env)
		for name, err := range map[string]error{"preview": previewErr, "confirmation": confirmErr} {
			if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "of lab and production") {
				t.Fatalf("%s for %s in two environments: %v", name, env, err)
			}
		}
	}

	h, err := workerchan.GetHost(ctx, db.SQL(), "wh_unassigned")
	if err != nil || !h.Unassigned || h.State != "pending" || h.ReviewedAddress != "" {
		t.Fatalf("the host changed: %+v, %v", h, err)
	}
}
