package acmeserver

import (
	"context"
	"crypto/elliptic"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func approveACME(t *testing.T, f fixture, action, profile string, more ...approval.Ref) approval.Approval {
	t.Helper()
	a, err := f.server.ca.Approvals.Create(f.ctx, "admin", approval.CreateInput{
		Kind: approval.SingleUse, Action: action, Objects: append([]approval.Ref{{Type: "acme_profile", ID: profile}}, more...),
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func authorizeACMEProfile(t *testing.T, f fixture, p Profile) Profile {
	t.Helper()
	approveACME(t, f, approval.ActionACMEActivate, p.ID)
	p, err := f.server.ActivateProfile(f.ctx, "admin", p.ID)
	if err != nil || p.ActivationPending || p.Directory == "" {
		t.Fatalf("activate profile = %+v, %v", p, err)
	}
	return p
}

func productionDraft(t *testing.T, f fixture, name string) Profile {
	t.Helper()
	ca := newRoot(t, f.server.ca, f.ctx, name+" CA", store.EnvProduction)
	p, err := f.server.CreateProfile(f.ctx, "admin", testProfile(name, ca, dns01))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIssuanceGrantWarningChangesWithoutExtendingGrant(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, nil)
	p := authorizeACMEProfile(t, f, productionDraft(t, f, "Warning interval"))
	approveACME(t, f, approval.ActionACMEEAB, p.ID)
	eab, secret, err := f.server.CreateEABWithDuration(f.ctx, "admin", p.ID, "Test", 21)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Zero()
	client := f.core(t, p, newKey(t, elliptic.P256()))
	if _, err := client.Accounts.NewEAB(acme.Account{}, eab.ID, encoding.EncodeToString(secret.Reveal())); err != nil {
		t.Fatal(err)
	}
	days := 14
	f.server.opts.CurrentGrantWarningDays = func() int { return days }
	for _, days = range []int{14, 21, 21, 7} {
		if err := f.server.Sweep(f.ctx); err != nil {
			t.Fatal(err)
		}
		var open bool
		if err := f.server.db().QueryRowContext(f.ctx, "SELECT EXISTS(SELECT 1 FROM alerts WHERE condition=? AND state='open')", grantExpiryCondition).Scan(&open); err != nil || open != (days >= 21) {
			t.Fatalf("warning for %d days: open=%v, error=%v", days, open, err)
		}
	}
	grant, err := f.server.ca.Approvals.Get(f.ctx, f.server.db(), eab.GrantID)
	if err != nil || grant.Expires.Sub(grant.Created) != 21*24*time.Hour {
		t.Fatal("warning changed the grant")
	}
}

func TestACMEProductionProfileRequiresApproval(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := productionDraft(t, f, "Production draft")
	if !p.ActivationPending || p.Directory != "" {
		t.Fatal("unapproved profile was published")
	}
	resp, err := f.http.Client().Get(f.server.base(p.ID) + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("pending directory returned %d", resp.StatusCode)
	}
	if _, _, err := f.server.CreateEAB(f.ctx, "admin", p.ID, "Pending profile"); !errors.Is(err, ErrInput) {
		t.Fatalf("credential for pending profile: %v", err)
	}
	other, err := f.server.CreateProfile(f.ctx, "admin", testProfile("Other draft", p.CAID, dns01))
	if err != nil {
		t.Fatal(err)
	}
	approveACME(t, f, approval.ActionACMEActivate, other.ID)
	if _, err := f.server.ActivateProfile(f.ctx, "admin", p.ID); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("activation without an approval for this profile: %v", err)
	}
	p = authorizeACMEProfile(t, f, p)
	var used int
	if err := f.server.db().QueryRow("SELECT COUNT(*) FROM approvals WHERE action=? AND state='used' AND used_by=?",
		approval.ActionACMEActivate, "acme:activate:"+p.ID).Scan(&used); err != nil || used != 1 {
		t.Fatalf("single-use activation approvals spent = %d, %v", used, err)
	}
}

func TestACMEApprovalsAreActionSpecific(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := productionDraft(t, f, "Action scope")
	eabApproval := approveACME(t, f, approval.ActionACMEEAB, p.ID)
	if _, err := f.server.ActivateProfile(f.ctx, "admin", p.ID); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("EAB approval was accepted for activation: %v", err)
	}
	if err := f.server.ca.Approvals.Revoke(f.ctx, "admin", eabApproval.ID); err != nil {
		t.Fatal(err)
	}
	p = authorizeACMEProfile(t, f, p)
	approveACME(t, f, approval.ActionACMEActivate, p.ID)
	if _, _, err := f.server.CreateEAB(f.ctx, "admin", p.ID, "Wrong action"); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("activation approval was accepted for EAB creation: %v", err)
	}
}

func TestACMEEnrollmentApprovalDraftsRequireConsole(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := productionDraft(t, f, "Draft session")
	ctx := approval.WithMCPToken(f.ctx, "test-token", "admin")
	for _, action := range []string{approval.ActionACMEActivate, approval.ActionACMEEAB} {
		t.Run(action, func(t *testing.T) {
			_, err := f.server.ca.Approvals.Create(ctx, "admin", approval.CreateInput{
				Kind: approval.SingleUse, Action: action, Objects: []approval.Ref{{Type: "acme_profile", ID: p.ID}},
			})
			if !errors.Is(err, approval.ErrInvalid) || !strings.Contains(err.Error(), "console session") {
				t.Fatalf("MCP drafted an enrollment approval or received the wrong refusal: %v", err)
			}
		})
	}
}

func TestACMEGrantCreationRequiresConsole(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := authorizeACMEProfile(t, f, productionDraft(t, f, "Grant session"))
	apv := approveACME(t, f, approval.ActionACMEEAB, p.ID)
	ctx := approval.WithMCPToken(f.ctx, "test-token", "admin")
	err := f.server.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, err := f.server.ca.Approvals.GrantACMEEnrollment(ctx, tx, "admin", p.ID, p.CAID, "test-eab", 30)
		return err
	})
	if !errors.Is(err, approval.ErrInvalid) || !strings.Contains(err.Error(), "console session") {
		t.Fatalf("MCP grant creation refusal: %v", err)
	}
	current, err := f.server.ca.Approvals.Get(f.ctx, f.server.db(), apv.ID)
	if err != nil || current.State != approval.StateActive {
		t.Fatalf("the refused request changed the console approval: %s (%v)", current.State, err)
	}
}

func TestACMERenewalRejectsInactiveEnrollment(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := authorizeACMEProfile(t, f, productionDraft(t, f, "Inactive enrollment"))
	for _, reason := range []string{"deactivated_account", "revoked_credential"} {
		t.Run(reason, func(t *testing.T) {
			approveACME(t, f, approval.ActionACMEEAB, p.ID)
			eab, secret := f.eab(t, p)
			account, err := f.core(t, p, newKey(t, elliptic.P256())).Accounts.NewEAB(acme.Account{}, eab.ID, secret)
			if err != nil {
				t.Fatal(err)
			}
			id := strings.TrimPrefix(account.Location, f.server.base(p.ID)+"/account/")
			if reason == "deactivated_account" {
				if err := f.server.DeactivateAccount(f.ctx, "admin", p.ID, id); err != nil {
					t.Fatal(err)
				}
			} else {
				// Isolate the credential guard. RevokeEAB normally deactivates
				// the account as well.
				if _, err := f.server.db().ExecContext(f.ctx, "UPDATE acmes_eab SET revoked_ms=? WHERE id=?", store.Ms(f.server.now()), eab.ID); err != nil {
					t.Fatal(err)
				}
			}
			a, err := f.server.ca.Approvals.Create(f.ctx, "admin", approval.CreateInput{
				Kind: approval.SingleUse, Action: approval.ActionACMERenewGrant,
				Objects: []approval.Ref{{Type: "acme_profile", ID: p.ID}, {Type: "acme_account", ID: id}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.server.RenewEnrollmentGrant(f.ctx, "admin", p.ID, id, 30); !errors.Is(err, ErrInput) {
				t.Fatalf("renewal with %s: %v", reason, err)
			}
			current, err := f.server.ca.Approvals.Get(f.ctx, f.server.db(), a.ID)
			if err != nil || current.State != approval.StateActive {
				t.Fatalf("refused renewal changed the single-use approval: %s (%v)", current.State, err)
			}
		})
	}
}

func TestACMEProductionEnrollmentGrants(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, func(context.Context, Profile, Proof) error { return nil })
	p := authorizeACMEProfile(t, f, productionDraft(t, f, "Standing grant"))
	if _, _, err := f.server.CreateEAB(f.ctx, "admin", p.ID, "No approval"); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("production EAB without single-use approval: %v", err)
	}
	approveACME(t, f, approval.ActionACMEEAB, p.ID)
	if _, _, err := f.server.CreateEABWithDuration(f.ctx, "admin", p.ID, "Too long", 36501); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("overlong grant: %v", err)
	}
	if _, _, err := f.server.CreateEABWithDuration(f.ctx, "admin", p.ID, "Not named", 365); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("a year under an approval that does not name it: %v", err)
	}
	for _, tt := range []struct {
		name string
		days int
		want time.Duration
	}{
		{"expiry", 1, 24 * time.Hour},
		{"revocation", 0, 90 * 24 * time.Hour},
		{"a year", 365, 365 * 24 * time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The invalid duration attempt must leave its approval available.
			if tt.days == 0 {
				approveACME(t, f, approval.ActionACMEEAB, p.ID)
			}
			if tt.days > 90 {
				approveACME(t, f, approval.ActionACMEEAB, p.ID, approval.Ref{Type: approval.EnrollmentDaysType, ID: strconv.Itoa(tt.days)})
			}
			eab, secret, err := f.server.CreateEABWithDuration(f.ctx, "admin", p.ID, tt.name, tt.days)
			if err != nil {
				t.Fatal(err)
			}
			defer secret.Zero()
			if _, _, err := f.server.CreateEAB(f.ctx, "admin", p.ID, "Approval already spent"); !errors.Is(err, approval.ErrRequired) {
				t.Fatalf("single-use EAB approval was reusable: %v", err)
			}
			a, err := f.server.ca.Approvals.Get(f.ctx, f.server.db(), eab.GrantID)
			if err != nil || a.Kind != approval.Standing || a.Action != approval.ActionACMEEnroll ||
				len(a.Objects) != 1 || a.Objects[0].ID != p.ID || a.Expires.Sub(a.Created) != tt.want {
				t.Fatalf("grant = %+v, %v", a, err)
			}
			client := f.core(t, p, newKey(t, elliptic.P256()))
			account, err := client.Accounts.NewEAB(acme.Account{}, eab.ID, encoding.EncodeToString(secret.Reveal()))
			if err != nil {
				t.Fatal(err)
			}
			id := strings.TrimPrefix(account.Location, f.server.base(p.ID)+"/account/")
			names := []string{"node.example.test"}
			version := issueEnrollmentVersion(t, f, client, elliptic.P256(), names, names)
			var audited int
			if err := f.server.db().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='approval.used' AND object_id=?
				AND json_extract(detail,'$.account')=? AND json_extract(detail,'$.version')=?`, a.ID, id, version.ID).Scan(&audited); err != nil || audited != 1 {
				t.Fatalf("issuance audit events = %d, %v", audited, err)
			}
			ready, err := client.Orders.New(names)
			if err != nil {
				t.Fatal(err)
			}
			auth, err := client.Authorizations.Get(ready.Authorizations[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Challenges.New(auth.Challenges[0].URL); err != nil {
				t.Fatal(err)
			}
			f.tick(t)
			if tt.days > 0 {
				clk.Advance(tt.want)
			} else if err := f.server.ca.Approvals.Revoke(f.ctx, "admin", a.ID); err != nil {
				t.Fatal(err)
			}
			_, err = client.Orders.New([]string{"node.example.test"})
			wantProblem(t, err, "unauthorized")
			_, err = client.Orders.UpdateForCSR(ready.Finalize, csrDER(t, newKey(t, elliptic.P256()), names...))
			wantProblem(t, err, "unauthorized")
		})
	}
}
