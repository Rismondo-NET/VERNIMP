package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"RenameCertificate": authz.Manage, "CheckCertificateRename": authz.Manage})
}

func renameTo(id, current, name string) CertificateRename {
	return CertificateRename{CertificateID: id, Current: current, Name: name}
}

// certificateRename is a certificate of the team "team" with one version and
// one binding.
func certificateRename(t *testing.T) consumerRemoval {
	t.Helper()
	r := newConsumerRemoval(t)
	ctx, q, at := t.Context(), r.db.SQL(), r.clk.Now()
	r.s.Approvals = &approval.Service{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	r.must(store.CreateUser(ctx, q, store.User{ID: "usr_admin", Username: "admin", Role: "admin"}))
	r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvProduction, Created: at}))
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "Mistake", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", RenewBeforeDays: 12, Paused: true, Environment: store.EnvProduction, OwnerTeamID: "team", Created: at}))
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "v1", CertificateID: "cert", OrderID: "order", Fingerprint: "first", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
	r.must(store.CreateBinding(ctx, q, store.Binding{ID: "b1", ConsumerID: "cns", ConnectionProfileID: "connection", CertificateID: "cert", Kind: "service", Created: at}))
	return r
}

func (r consumerRemoval) certificate() store.Certificate {
	r.t.Helper()
	c, err := store.GetCertificate(r.t.Context(), r.db.SQL(), "cert")
	r.must(err)
	return c
}

// certificateAudit reads the rename events of the certificate.
func (r consumerRemoval) certificateAudit() []string {
	r.t.Helper()
	rows, err := r.db.SQL().QueryContext(r.t.Context(), `SELECT detail FROM audit_log WHERE action='certificate.renamed' AND object_type='certificate' AND object_id='cert' ORDER BY seq`)
	r.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var detail string
		r.must(rows.Scan(&detail))
		out = append(out, detail)
	}
	r.must(rows.Err())
	return out
}

func (r consumerRemoval) standing() string {
	r.t.Helper()
	hash, _, err := approval.StandingReplacement(r.t.Context(), r.db.SQL(), r.certificate(), r.clk.Now())
	r.must(err)
	grant, err := r.s.Approvals.Create(r.t.Context(), "usr_admin", approval.CreateInput{Kind: approval.Standing, CertificateID: "cert",
		ScopeHash: hash, End: r.clk.Now().Add(24 * time.Hour), Actions: []string{approval.ActionRenew}})
	r.must(err)
	return grant.ID
}

// The rights are those of pausing: a global administrator or a manager of the
// owner team. Reading for the owner team, or managing another one, is not enough.
func TestRenameCertificateRights(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx := t.Context()
	r.must(store.CreateTeam(ctx, r.db.SQL(), store.Team{ID: "other", Name: "other"}))
	for _, tt := range []struct {
		name string
		who  Acting
		want error
	}{
		{"viewer", r.as(authz.Viewer), authz.ErrRole},
		{"operator", r.as(authz.Operator), authz.ErrRole},
		{"reader of the owner team", r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamRead}), authz.ErrRole},
		{"manager of another team", r.as(authz.Scoped, store.TeamGrant{TeamID: "other", Access: authz.TeamManage}), store.ErrNotFound},
	} {
		if err := tt.who.RenameCertificate(ctx, renameTo("cert", "Mistake", "Gateway")); !errors.Is(err, tt.want) {
			t.Fatalf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
	if got := r.certificate().Name; got != "Mistake" || len(r.certificateAudit()) != 0 {
		t.Fatalf("a refused rename changed or audited something: %q", got)
	}
}

// Only the name changes. The definition, versions and bindings read back as
// they were, and no job is created.
func TestRenameCertificateChangesOnlyTheName(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	type attached struct {
		Versions []store.Version
		Bindings []store.Binding
		Jobs     int
		Approval string
	}
	_, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,objects,certificate_id,created_by,created_ms,expires_ms)
		VALUES('apr','single_use','active','reissue_deliver','[{"type":"certificate","id":"cert"}]','cert','usr_admin',0,?)`, store.Ms(r.clk.Now().Add(time.Hour)))
	r.must(err)
	read := func() attached {
		t.Helper()
		var a attached
		var err error
		a.Versions, err = store.ListVersions(ctx, q, "cert")
		r.must(err)
		a.Bindings, err = store.ListBindings(ctx, q, "cns", "cert")
		r.must(err)
		r.must(q.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs`).Scan(&a.Jobs))
		r.must(q.QueryRowContext(ctx, `SELECT state||objects||certificate_id||expires_ms FROM approvals WHERE id='apr'`).Scan(&a.Approval))
		return a
	}
	definition, before := r.certificate(), read()
	if len(before.Versions) != 1 || len(before.Bindings) != 1 {
		t.Fatalf("fixture: %+v", before)
	}

	r.must(admin.RenameCertificate(ctx, renameTo("cert", "Mistake", "Gateway 01")))
	definition.Name = "Gateway 01"
	if got := r.certificate(); !reflect.DeepEqual(got, definition) {
		t.Fatalf("the rename changed more than the name:\n%+v\n%+v", got, definition)
	}
	if got := read(); !reflect.DeepEqual(got, before) {
		t.Fatalf("the rename changed what is attached:\n%+v\n%+v", got, before)
	}
	// The same name again changes and records nothing.
	r.must(admin.RenameCertificate(ctx, renameTo("cert", "Gateway 01", "Gateway 01")))
	want := `{"name":"Gateway 01","ownerTeamId":"team","previous_name":"Mistake"}`
	if got := r.certificateAudit(); len(got) != 1 || got[0] != want {
		t.Fatalf("audit: %v, want %s", got, want)
	}
	// A manager of the owner team may as well.
	r.must(r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}).RenameCertificate(ctx, renameTo("cert", "Gateway 01", "Gateway 02")))
	if got := r.certificate().Name; got != "Gateway 02" {
		t.Fatalf("team rename: %q", got)
	}
}

func TestRenameCertificateRefusals(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert2", Name: "Taken", CAProfileID: "ca", Names: []string{"other.test"},
		KeyPolicy: "ecdsa-p256", Environment: store.EnvProduction, Created: r.clk.Now()}))
	refuse := func(label, current, name, message string, want error) {
		t.Helper()
		err := admin.RenameCertificate(ctx, renameTo("cert", current, name))
		if !errors.Is(err, want) || !strings.Contains(err.Error(), message) {
			t.Fatalf("%s: %v", label, err)
		}
		if got := r.certificate().Name; got != "Mistake" || len(r.certificateAudit()) != 0 {
			t.Fatalf("%s: a refused rename changed or audited something: %q", label, got)
		}
	}
	refuse("stale", "An older name", "Fresh", `renamed this certificate to "Mistake"`, ErrConflict)
	refuse("duplicate", "Mistake", "Taken", `already named "Taken"`, ErrConflict)
	// Known before anybody is asked to confirm.
	if err := admin.CheckCertificateRename(ctx, renameTo("cert", "Mistake", "Taken")); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), `already named "Taken"`) {
		t.Fatalf("duplicate before confirmation: %v", err)
	}
	r.must(admin.CheckCertificateRename(ctx, renameTo("cert", "Mistake", "Fresh")))
	r.must(admin.CheckCertificateRename(ctx, renameTo("cert", "Mistake", "Mistake")))
	for _, bad := range []string{"", " leading space", "-dash", strings.Repeat("x", 65), "bad/slash"} {
		refuse("invalid", "Mistake", bad, "", ErrInvalid)
	}
	if err := admin.RenameCertificate(ctx, renameTo("gone", "x", "Fresh")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}

	// VERNIMP generates this name from the enrollment.
	_, err := q.ExecContext(ctx, `INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('cert','csr',x'00')`)
	r.must(err)
	refuse("external CSR", "Mistake", "Fresh", "VERNIMP generates the name", ErrConflict)
	_, err = q.ExecContext(ctx, `DELETE FROM csr_enrollments`)
	r.must(err)

	// The restored copy of a server changes nothing until it is released.
	r.must(r.s.Audit.RaiseAlert(ctx, q, "system", "restore", "restored", "test"))
	refuse("restore hold", "Mistake", "Fresh", "", ErrConflict)
}

// confirmedPerson is a context in which a person just confirmed the change.
func (r consumerRemoval) confirmedPerson(reused bool) context.Context {
	return approval.WithConfirmation(r.t.Context(), authn.Confirmation{Method: "password", At: r.clk.Now(), Reused: reused},
		func(context.Context, store.Querier) error { return nil })
}

func (r consumerRemoval) reviewed() string {
	r.t.Helper()
	hash, _, err := approval.StandingReplacement(r.t.Context(), r.db.SQL(), r.certificate(), r.clk.Now())
	r.must(err)
	return hash
}

func (r consumerRemoval) covering() []approval.Approval {
	r.t.Helper()
	grants, err := r.s.Approvals.StandingFor(r.t.Context(), r.db.SQL(), "cert")
	r.must(err)
	return grants
}

// stored is everything a rename may change, for comparing before and after.
func (r consumerRemoval) stored() string {
	r.t.Helper()
	var out string
	r.must(r.db.SQL().QueryRowContext(r.t.Context(), `SELECT
		(SELECT json_group_array(json_array(id,name)) FROM certificates) ||
		(SELECT json_group_array(json_array(id,kind,state,action,objects,certificate_id,ca_profile_id,binding_ids,actions,reason,created_by,
			created_ms,expires_ms,used_ms,revoked_ms,revoked_by,superseded_by)) FROM approvals) ||
		(SELECT COUNT(*) FROM audit_log) || (SELECT COUNT(*) FROM jobs)`).Scan(&out))
	return out
}

// The grant moves with the name in one step: the same bindings, actions, end
// date and reason, given by the administrator who confirmed it. Every other
// approval stays as it was.
func TestRenameCertificateGivesItsStandingApprovalAgain(t *testing.T) {
	t.Parallel()
	for _, dated := range []bool{true, false} {
		r := certificateRename(t)
		ctx, q := t.Context(), r.db.SQL()
		end := time.Time{}
		if dated {
			end = r.clk.Now().Add(48 * time.Hour)
		}
		r.must(store.CreateUser(ctx, q, store.User{ID: "usr_before", Username: "before", Role: "admin"}))
		old, err := r.s.Approvals.Create(ctx, "usr_before", approval.CreateInput{Kind: approval.Standing, CertificateID: "cert", ScopeHash: r.reviewed(),
			End: end, BindingIDs: []string{"b1"}, Actions: []string{approval.ActionRenew, approval.ActionDeliver}, Reason: "Maintained by the network team"})
		r.must(err)
		// Another certificate's standing approval, an enrollment grant and a
		// single-use approval are not this grant.
		r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert2", Name: "Other", CAProfileID: "ca", Names: []string{"other.test"},
			KeyPolicy: "ecdsa-p256", Environment: store.EnvProduction, Created: r.clk.Now()}))
		for _, row := range []string{
			`('other','standing','active','','[]','cert2')`,
			`('enrollment','standing','active','acme_enroll','[{"type":"acme_profile","id":"profile"}]','')`,
			`('single','single_use','active','renew','[{"type":"certificate","id":"cert"}]','')`,
		} {
			_, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,objects,certificate_id,created_by,created_ms,expires_ms)
				SELECT v.column1,v.column2,v.column3,v.column4,v.column5,v.column6,'usr_before',0,? FROM (VALUES `+row+`) v`, store.Ms(r.clk.Now().Add(time.Hour)))
			r.must(err)
		}
		others := func() string {
			t.Helper()
			var out string
			r.must(q.QueryRowContext(ctx, `SELECT json_group_array(json_array(id,state,action,objects,certificate_id,created_by,expires_ms,superseded_by))
				FROM approvals WHERE id IN ('other','enrollment','single')`).Scan(&out))
			return out
		}
		untouched := others()

		in := renameTo("cert", "Mistake", "Gateway")
		in.ApprovalScopeHash = r.reviewed()
		r.must(r.as(authz.Admin).CheckCertificateRename(ctx, in))
		r.must(r.as(authz.Admin).RenameCertificate(r.confirmedPerson(false), in))

		grants := r.covering()
		if r.certificate().Name != "Gateway" || len(grants) != 1 {
			t.Fatalf("the renamed certificate has %d standing approvals in force", len(grants))
		}
		got := grants[0]
		if got.ID == old.ID || got.CreatedBy != "usr_admin" || got.Reason != old.Reason || got.CAProfileID != old.CAProfileID ||
			!got.Expires.Equal(old.Expires) || !reflect.DeepEqual(got.BindingIDs, old.BindingIDs) || !reflect.DeepEqual(got.Actions, old.Actions) {
			t.Fatalf("the approval changed in more than the name and the person:\n%+v\n%+v", old, got)
		}
		ended, err := r.s.Approvals.Get(ctx, q, old.ID)
		r.must(err)
		if ended.State != approval.StateRevoked || ended.RevokedBy != "usr_admin" || ended.SupersededBy != got.ID {
			t.Fatalf("the old approval: %+v", ended)
		}
		if now := others(); now != untouched {
			t.Fatalf("the rename changed other approvals:\n%s\n%s", untouched, now)
		}
		want := fmt.Sprintf(`{"approval":%q,"name":"Gateway","ownerTeamId":"team","previous_approval":%q,"previous_name":"Mistake"}`, got.ID, old.ID)
		if events := r.certificateAudit(); len(events) != 1 || events[0] != want {
			t.Fatalf("audit: %v, want %s", events, want)
		}
		var linked int
		r.must(q.QueryRowContext(ctx, `SELECT
			(SELECT COUNT(*) FROM audit_log WHERE action='approval.revoked' AND object_id=? AND json_extract(detail,'$.replacement')=?) +
			(SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND json_extract(detail,'$.authentication')='password') +
			(SELECT COUNT(*) FROM audit_log WHERE action='approval.superseded' AND object_id='cert' AND json_extract(detail,'$.replacement')=?)`,
			old.ID, got.ID, got.ID, got.ID).Scan(&linked))
		if linked != 3 {
			t.Fatalf("%d of 3 linked approval events", linked)
		}

		// The old grant does not come back with the old name.
		in = renameTo("cert", "Gateway", "Mistake")
		in.ApprovalScopeHash = r.reviewed()
		r.must(r.as(authz.Admin).RenameCertificate(r.confirmedPerson(false), in))
		if grants := r.covering(); len(grants) != 1 || grants[0].ID == old.ID || grants[0].ID == got.ID {
			t.Fatalf("renaming back: %+v", grants)
		}
	}
}

// Whoever may not give the standing approval cannot rename, and a refusal or
// a failure at any point leaves the name, the approvals and the audit log as
// they were.
func TestRenameCertificateWithAStandingApprovalIsAllOrNothing(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q := t.Context(), r.db.SQL()
	r.standing()
	admin, manager := r.as(authz.Admin), r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage})
	in := renameTo("cert", "Mistake", "Gateway")
	confirmed := in
	confirmed.ApprovalScopeHash = r.reviewed()
	stale := in
	stale.ApprovalScopeHash = "an earlier preview"
	before := r.stored()
	refuse := func(label string, err, want error, message string) {
		t.Helper()
		if err == nil || (want != nil && !errors.Is(err, want)) || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v", label, err)
		}
		if now := r.stored(); now != before {
			t.Fatalf("%s: something changed:\n%s\n%s", label, before, now)
		}
	}
	refuse("manager", manager.RenameCertificate(ctx, in), ErrConflict, "Only a global administrator")
	refuse("manager with a confirmation", manager.RenameCertificate(r.confirmedPerson(false), confirmed), authz.ErrRole, "")
	refuse("manager, check", manager.CheckCertificateRename(ctx, confirmed), authz.ErrRole, "")
	refuse("administrator without the approval", admin.RenameCertificate(r.confirmedPerson(false), in), ErrConflict, "a standing approval")
	refuse("administrator without a confirmation", admin.RenameCertificate(ctx, confirmed), authz.ErrRole, "")
	refuse("MCP token", admin.RenameCertificate(approval.WithMCPToken(r.confirmedPerson(false), "mcp_tok", string(authz.Admin)), confirmed), authz.ErrRole, "")
	refuse("changed approval", admin.RenameCertificate(r.confirmedPerson(false), stale), approval.ErrUnavailable, "Review it again")
	refuse("changed approval, check", admin.CheckCertificateRename(ctx, stale), ErrConflict, "Review it again")
	lost := approval.WithConfirmation(ctx, authn.Confirmation{Method: "password", At: r.clk.Now()},
		func(context.Context, store.Querier) error { return authz.ErrRole })
	refuse("session ended", admin.RenameCertificate(lost, confirmed), authz.ErrRole, "")
	_, err := q.ExecContext(ctx, `UPDATE users SET role='operator' WHERE id='usr_admin'`)
	r.must(err)
	confirmed.ApprovalScopeHash = r.reviewed()
	refuse("role removed meanwhile", admin.RenameCertificate(r.confirmedPerson(false), confirmed), authz.ErrRole, "")
	_, err = q.ExecContext(ctx, `UPDATE users SET role='admin' WHERE id='usr_admin'`)
	r.must(err)
	confirmed.ApprovalScopeHash = r.reviewed()

	for _, event := range []string{"approval.superseded", "approval.created", "approval.revoked", "certificate.renamed"} {
		_, err := q.ExecContext(ctx, `CREATE TRIGGER refuse BEFORE INSERT ON audit_log WHEN NEW.action='`+event+`' BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
		r.must(err)
		refuse(event, admin.RenameCertificate(r.confirmedPerson(false), confirmed), nil, "audit storage unavailable")
		_, err = q.ExecContext(ctx, `DROP TRIGGER refuse`)
		r.must(err)
	}
	if len(r.covering()) != 1 {
		t.Fatal("the approval no longer covers the certificate")
	}
	r.must(admin.RenameCertificate(r.confirmedPerson(false), confirmed))
}

// A reused confirmation is enough for the same grant, but not to take over the
// grant of an administrator who lost access, as when giving one.
func TestRenameCertificateTakesOverAnApprovalOnlyWithAFreshConfirmation(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q := t.Context(), r.db.SQL()
	r.must(store.CreateUser(ctx, q, store.User{ID: "usr_gone", Username: "gone", Role: "admin"}))
	_, err := r.s.Approvals.Create(ctx, "usr_gone", approval.CreateInput{Kind: approval.Standing, CertificateID: "cert", ScopeHash: r.reviewed(), Actions: []string{approval.ActionRenew}})
	r.must(err)
	_, err = q.ExecContext(ctx, `UPDATE users SET disabled=1 WHERE id='usr_gone'`)
	r.must(err)
	in := renameTo("cert", "Mistake", "Gateway")
	in.ApprovalScopeHash = r.reviewed()
	before := r.stored()
	if err := r.as(authz.Admin).RenameCertificate(r.confirmedPerson(true), in); !errors.Is(err, approval.ErrInvalid) || r.stored() != before {
		t.Fatalf("a reused confirmation took over the approval: %v", err)
	}
	r.must(r.as(authz.Admin).RenameCertificate(r.confirmedPerson(false), in))
	in = renameTo("cert", "Gateway", "Gateway 2")
	in.ApprovalScopeHash = r.reviewed()
	r.must(r.as(authz.Admin).RenameCertificate(r.confirmedPerson(true), in))
}

// A standing approval that no longer matches does not stop a rename, and a
// rename back to the name it was given for must not put it back in force.
func TestRenameCertificateDoesNotReviveAnOldStandingApproval(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	r.standing()
	environment := func(value string) {
		t.Helper()
		_, err := q.ExecContext(ctx, `UPDATE certificates SET environment=? WHERE id='cert'`, value)
		r.must(err)
	}
	environment(store.EnvStaging)
	if len(r.covering()) != 0 {
		t.Fatal("fixture: the standing approval still covers the certificate")
	}
	r.must(admin.RenameCertificate(ctx, renameTo("cert", "Mistake", "Gateway")))
	environment(store.EnvProduction)
	before := r.stored()
	back := renameTo("cert", "Gateway", "Mistake")
	if err := admin.RenameCertificate(ctx, back); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "earlier standing approval") || r.stored() != before {
		t.Fatalf("the rename revived an approval: %v", err)
	}
	back.ApprovalScopeHash = r.reviewed()
	if err := admin.RenameCertificate(r.confirmedPerson(false), back); !errors.Is(err, ErrConflict) || r.stored() != before {
		t.Fatalf("the confirmed rename revived an approval: %v", err)
	}
}

// Approvals from before scope snapshots do not name the certificate by its
// name. They keep covering it, so the rename gives nothing again.
func TestRenameCertificateLeavesALegacyStandingApproval(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q := t.Context(), r.db.SQL()
	id := r.standing()
	_, err := q.ExecContext(ctx, `UPDATE approvals SET objects='[]' WHERE id=?`, id)
	r.must(err)
	r.must(r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}).RenameCertificate(ctx, renameTo("cert", "Mistake", "Gateway")))
	if grants := r.covering(); len(grants) != 1 || grants[0].ID != id {
		t.Fatalf("legacy approval: %+v", grants)
	}
}

// A revision that differs only in its name is not a revision. The refusal
// names the action that changes the name.
func TestRevisingOnlyTheNamePointsToRename(t *testing.T) {
	t.Parallel()
	r, _ := revisionFixture(t)
	in := CertificateInput{Name: "Better name", Environment: "staging", CAProfileID: "staging", DNSProfileIDs: []string{"dns-staging"},
		Names: []string{"old.example.test"}, KeyPolicy: "rsa-3072"}
	_, id, err := r.as(authz.Admin).ReviseCertificate(t.Context(), "original", in, "")
	if err == nil || id != "" || !strings.Contains(err.Error(), "use Rename") {
		t.Fatalf("%q %v", id, err)
	}
}

// Somebody who lost team access after the first check learns nothing in the
// write transaction, not even which names are taken: rights are checked there
// before the name.
func TestRenameCertificateRechecksRightsBeforeTheName(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert2", Name: "Taken", CAProfileID: "ca", Names: []string{"other.test"},
		KeyPolicy: "ecdsa-p256", Environment: store.EnvProduction, Created: r.clk.Now()}))
	lost, err := withTeamAuthorization(ctx, q, func(_ context.Context, q store.Querier) (string, error) {
		if _, inTx := q.(*sql.Tx); inTx {
			return "", authz.ErrRole // The membership ended between the first check and the write.
		}
		return "team", nil
	})
	r.must(err)
	for _, name := range []string{"Taken", "Fresh"} {
		if err := admin.RenameCertificate(lost, renameTo("cert", "Mistake", name)); !errors.Is(err, authz.ErrRole) || errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if got := r.certificate().Name; got != "Mistake" || len(r.certificateAudit()) != 0 {
		t.Fatalf("a refused rename changed or audited something: %q", got)
	}
}
