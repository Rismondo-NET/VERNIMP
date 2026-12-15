package lifecycle

import (
	"errors"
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
// Once a configured network holds its address, the environment follows from
// that network: the preview of the adoption says so with the same reason the
// confirmation refuses with, instead of offering an environment choice that
// the confirmation will refuse. Nothing is written by either.
func TestAnAdoptionPreviewRefusesANetworkConfiguredSinceTheRequest(t *testing.T) {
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
	environments := func(lab ...string) authz.Environments {
		t.Helper()
		devices, err := netguard.ParseAddressList(lab)
		if err != nil {
			t.Fatal(err)
		}
		envs, err := authz.Environments{LabDevices: devices}.Validated()
		if err != nil {
			t.Fatal(err)
		}
		return envs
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

	// The lab network now holds the address.
	s.Environments = environments("10.10.0.0/16", "10.99.0.0/24")
	_, previewErr := s.ScopeOf(ctx, question)
	_, confirmErr := admin.AdoptWorkerHost(ctx, "wh_unassigned", fp, store.EnvLab)
	for name, err := range map[string]error{"preview": previewErr, "confirmation": confirmErr} {
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "10.99.0.7 now belongs to the configured lab device addresses") ||
			!strings.Contains(err.Error(), "cannot be chosen") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if previewErr.Error() != confirmErr.Error() {
		t.Fatalf("the preview says %q, the confirmation %q", previewErr, confirmErr)
	}
	// Without a chosen environment, and for another choice, the same reason.
	for _, env := range []string{"", store.EnvProduction} {
		q := question
		q.AdoptionEnvironment = env
		if _, err := s.ScopeOf(ctx, q); err == nil || err.Error() != previewErr.Error() {
			t.Fatalf("preview choosing %q: %v", env, err)
		}
	}
	h, err := workerchan.GetHost(ctx, db.SQL(), "wh_unassigned")
	if err != nil || !h.Unassigned || h.State != "pending" || h.ReviewedAddress != "" {
		t.Fatalf("the host changed: %+v, %v", h, err)
	}

	// A host that is not unassigned is not judged by this rule.
	if err := s.adoptionNetworkClaimed(workerchan.Host{Address: "10.99.0.7"}); err != nil {
		t.Fatalf("assigned host: %v", err)
	}
}
