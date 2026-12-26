package approval

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestMCPAdmissionRefusesStaleTeamGrantsWithoutSpendingApproval_R3(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "teams.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	service := &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	q := db.SQL()
	admin := store.User{ID: "administrator", Username: "admin", Role: string(authz.Admin), Created: clk.Now()}
	user := store.User{ID: "operator", Username: "operator", Role: string(authz.Scoped), Created: clk.Now()}
	for _, u := range []store.User{admin, user} {
		if err := store.CreateUser(ctx, q, u); err != nil {
			t.Fatal(err)
		}
	}
	grants := []store.TeamGrant{{TeamID: "engineering", Access: authz.TeamManage}, {TeamID: "operations", Access: authz.TeamRead}}
	for _, grant := range grants {
		if err := store.CreateTeam(ctx, q, store.Team{ID: grant.TeamID, Name: grant.TeamID}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		for _, grant := range grants {
			if err := store.ReplaceTeamMemberSources(ctx, tx, grant.TeamID, []store.TeamMemberSource{
				{TeamID: grant.TeamID, Source: "local", Principal: user.ID, Access: grant.Access},
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "Lab CA", DirectoryURL: "https://ca.example.test/directory",
		Environment: store.EnvLab, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	cert := store.Certificate{ID: "cert", Name: "Lab certificate", Names: []string{"node.example.test"}, CAProfileID: "ca",
		OwnerTeamID: "engineering", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: clk.Now()}
	if err := store.CreateCertificate(ctx, q, cert); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMCPSettings(ctx, q, store.MCPSettings{Enabled: true, LabApprovalRequired: true, DirectoryVerificationDays: 1}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateMCPToken(ctx, q, store.MCPToken{ID: "token", Name: "Automation", UserID: user.ID, CreatedBy: user.ID,
		Role: user.Role, TeamGrants: grants, Scopes: []string{"certificates:renew"}, Created: clk.Now()}, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	scope := Scope{Action: ActionForceRenew, Certificate: cert.ID, CAProfile: cert.CAProfileID}
	grant, err := service.Create(ctx, admin.ID, CreateInput{Kind: SingleUse, Action: scope.Action, Objects: scope.Named(), Reason: "Lab renewal"})
	if err != nil {
		t.Fatal(err)
	}

	inFlight := WithMCPTool(WithMCPToken(authn.WithMCPTeamGrants(ctx, grants), "token", user.Role), "renew_certificate", "certificates:renew")
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		return store.ReplaceTeamMemberSources(ctx, tx, "engineering", nil)
	}); err != nil {
		t.Fatal(err)
	}
	err = db.Tx(inFlight, func(tx *sql.Tx) error {
		if _, err := CheckMCPAdmission(inFlight, tx, user.ID, clk.Now()); !errors.Is(err, ErrUnavailable) || !errors.Is(err, authn.ErrSession) {
			t.Errorf("stale authorization reached admission: %v", err)
		}
		_, err := service.Admit(inFlight, tx, scope, user.ID, "job")
		return err
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("expected a refusal to spend the approval, got %v", err)
	}
	got, err := service.Get(ctx, q, grant.ID)
	if err != nil || got.State != StateActive || !got.Used.IsZero() {
		t.Fatalf("single-use approval was spent after the grant changed: %v, %v", got.State, err)
	}
	var used int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='approval.used' AND object_id=?`, grant.ID).Scan(&used); err != nil || used != 0 {
		t.Fatalf("approval consumption audit count = %d (%v)", used, err)
	}
}

// With approvals switched off for tokens, an administrator's token still acts
// alone only for what is on the closed list. A new action, a new kind of job
// and a new action of a retried job wait for a person.
func TestMCPAutomaticApprovalIsAClosedList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "automatic.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk, q := clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)), db.SQL()
	service := &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	admin := store.User{ID: "admin", Username: "admin", Role: "admin", Created: clk.Now()}
	for _, err := range []error{
		store.CreateUser(ctx, q, admin),
		store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "Lab CA", DirectoryURL: "https://ca.example.test/directory", Environment: store.EnvLab, Created: clk.Now()}),
		store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "Lab certificate", Names: []string{"node.example.test"}, CAProfileID: "ca",
			Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: clk.Now()}),
		store.PutMCPSettings(ctx, q, store.MCPSettings{Enabled: true, DirectoryVerificationDays: 1}),
		store.CreateMCPToken(ctx, q, store.MCPToken{ID: "token", Name: "Automation", UserID: "admin", CreatedBy: "admin", Role: "admin",
			Scopes: []string{"work:retry"}, Created: clk.Now()}, [32]byte{1}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	mcp := WithMCPTool(WithMCPToken(ctx, "token", "admin"), "retry_job", "work:retry")
	for _, tc := range []struct {
		action, kind, jobAction string
		automatic               bool
	}{
		{ActionForceRenew, "", "", true}, {ActionRenew, "", "", true}, {ActionIssue, "", "", false},
		{ActionRetry, "issue", ActionForceRenew, true}, {ActionRetry, "deploy", ActionDeliver, true}, {ActionRetry, "rollback", ActionRollback, true},
		{ActionRetry, "inspect_host", "", true},
		{ActionRetry, "issue", "invented_action", false}, {ActionRetry, "deploy", ActionRollback, false},
		{ActionRetry, "invented_kind", ActionDeliver, false}, {ActionRetry, "invented_kind", "", false}, {ActionRetry, "inspect_host", "invented_action", false},
		{ActionRetry, "initialize_binding", ActionDeliver, false}, {ActionRetry, "trust_root", ActionTrustRoot, false},
	} {
		sc := Scope{Action: tc.action, Certificate: "cert", CAProfile: "ca", JobAction: tc.jobAction}
		if tc.kind != "" {
			sc.Job = store.NewID("job")
			if _, err := q.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,next_run_ms,created_ms,updated_ms)
				VALUES(?,?,?,'certificate','cert','lock','needs_attention','{}',0,0,0)`, sc.Job, tc.kind, sc.Job); err != nil {
				t.Fatal(err)
			}
		}
		err := db.Tx(mcp, func(tx *sql.Tx) error {
			_, err := service.Admit(mcp, tx, sc, "admin", "job")
			return err
		})
		if tc.automatic && err != nil || !tc.automatic && !errors.Is(err, ErrRequired) {
			t.Errorf("%s of %q with %q: %v, automatic %t", tc.action, tc.kind, tc.jobAction, err, tc.automatic)
		}
	}
	// Without the permission nothing is approved, whatever the settings say.
	other := WithMCPTool(WithMCPToken(ctx, "token", "admin"), "renew_certificate", "certificates:renew")
	for _, ctx := range []context.Context{other, WithMCPToken(ctx, "token", "admin")} {
		if err := db.Tx(ctx, func(tx *sql.Tx) error {
			_, err := service.Admit(ctx, tx, Scope{Action: ActionForceRenew, Certificate: "cert", CAProfile: "ca"}, "admin", "job")
			return err
		}); !errors.Is(err, ErrUnavailable) {
			t.Errorf("admission without the permission: %v", err)
		}
	}
}
