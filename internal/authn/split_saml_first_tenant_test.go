package authn

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// The old group still maps to admin. Carrying it across the split would
// outrank the new assertion, as well as preserving an obsolete team grant.
func seedSAMLFirstTenant(t *testing.T, source *Service, account store.SplitSAMLAccount) {
	t.Helper()
	ctx := t.Context()
	u := store.User{ID: account.UserID, IDPTenant: account.IDPTenant, IDPSubject: account.IDPSubject,
		Username: SourceDirectory + ":" + account.IDPTenant + ":" + account.IDPSubject,
		Role:     string(authz.Admin), DisplayName: "Earlier", Created: source.Clock.Now()}
	team := store.Team{ID: store.NewID("team"), Name: "Earlier team"}
	tx, err := source.DB.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer tx.Rollback()
	accessOK(t, store.CreateUser(ctx, tx, u))
	accessOK(t, store.RecordDirectoryVerification(ctx, tx, u.ID, source.Clock.Now()))
	accessOK(t, store.CreateTeam(ctx, tx, team))
	accessOK(t, store.ReplaceTeamMemberSources(ctx, tx, team.ID, []store.TeamMemberSource{
		{Source: SourceDirectory, Principal: splitOtherGroup, Access: "manage"},
	}))
	accessOK(t, store.ReplaceVerifiedTeamGroups(ctx, tx, u.ID, SourceDirectory, []string{splitOtherGroup}))
	accessOK(t, tx.Commit())
	q := source.DB.SQL()
	grants, err := store.TeamGrants(ctx, q, u)
	accessOK(t, err)
	if len(grants) != 1 || grants[0] != (store.TeamGrant{TeamID: team.ID, Access: "manage"}) ||
		samlCount(t, q, `SELECT count(*) FROM users WHERE id=? AND role='admin' AND directory_verified_ms IS NOT NULL`, u.ID) != 1 {
		t.Fatal("missing prior Combined authority")
	}
}

func migrateSAMLFirstTenant(t *testing.T, account store.SplitSAMLAccount, recordPreparing bool) splitSAMLFixture {
	t.Helper()
	ctx := t.Context()
	policy := store.EntraRoles{GroupMapping: true, Groups: []store.GroupRole{
		{Group: splitOtherGroup, DisplayName: "Earlier administrators", Role: "admin"},
		{Group: accessGroup, DisplayName: "Current operators", Role: "operator"},
	}}
	source, f, cfg := stageSAMLMappingPolicy(t, policy, false, func(s *Service) { seedSAMLFirstTenant(t, s, account) })
	accounts := []store.SplitSAMLAccount{account}
	id, platform := f.platformID, f.service
	write := func(stage func(*sql.Tx) error) {
		t.Helper()
		db, err := store.OpenExisting(ctx, platform.DB.Path())
		accessOK(t, err)
		err = db.Tx(ctx, stage)
		accessOK(t, db.Close())
		accessOK(t, err)
	}
	from := samlReceiptSnapshot(t, source)
	write(func(tx *sql.Tx) error {
		return store.StageSplitSAMLAccounts(ctx, from, tx, id, SourceDirectory, cfg, accounts)
	})
	accessOK(t, from.Rollback())
	// Pin the freshly checked source through the next independent writer.
	from, dst := samlReceiptSnapshot(t, source), samlReceiptSnapshot(t, platform)
	accessOK(t, store.CheckStagedSplitSAMLAccounts(ctx, from, dst, id, SourceDirectory, cfg, accounts))
	accessOK(t, dst.Rollback())
	write(func(tx *sql.Tx) error {
		return store.StageSplitSAMLLocalUsers(ctx, from, tx, id, SourceDirectory, cfg, accounts)
	})
	accessOK(t, from.Rollback())
	from, dst = samlReceiptSnapshot(t, source), samlReceiptSnapshot(t, platform)
	accessOK(t, store.CheckStagedSplitSAMLUsers(ctx, from, dst, id, SourceDirectory, cfg, accounts))
	accessOK(t, dst.Rollback())
	accessOK(t, from.Rollback())
	if recordPreparing {
		accessOK(t, platform.Audit.Append(ctx, audit.Event{Actor: "system", Action: "platform.preparing", ObjectType: "instance", ObjectID: id}))
	}
	accessOK(t, platform.PrepareMigrationAccess(ctx, splitFirst, "First", f.root.ID))
	from, dst = samlReceiptSnapshot(t, source), samlReceiptSnapshot(t, platform)
	accessOK(t, store.CheckSplitSAMLAccess(ctx, from, dst, id, SourceDirectory, cfg, accounts, splitFirst, f.root.ID))
	accessOK(t, dst.Rollback())
	accessOK(t, from.Rollback())
	return f
}

// Isolated authn fixture only: one login-ready journal, not app publication
// or evidence of any reconciliation in the tenant database.
func (f *splitSAMLFixture) activateFirstTenant(t *testing.T) journalFixture {
	t.Helper()
	return f.activateFirstTenantFrom(t, f.service.DB, f.service.Audit)
}

func (f *splitSAMLFixture) activateFirstTenantFrom(t *testing.T, db *store.DB, journal *audit.Writer) journalFixture {
	t.Helper()
	ctx := t.Context()
	accessOK(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "platform", Preparing: true}, store.DatabaseRole{Role: "platform"}))
	f.service = NewPlatform(db, f.clk, journal)
	cell := newTestJournal(t)
	accessOK(t, store.SetDatabaseRole(ctx, cell.DB.SQL(), store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: splitFirst, PlatformInstanceID: f.platformID}))
	journal.BindTenantJournals(map[string]audit.TenantJournal{
		splitFirst: {Writer: audit.New(cell.DB, f.clk), Generation: 1, Default: true, Ready: func() bool { return true }},
	})
	return cell
}

func (f *splitSAMLFixture) firstTenantExchange(t *testing.T, account store.SplitSAMLAccount) (journalFixture, checkedSAML, audit.Head) {
	t.Helper()
	cell := f.activateFirstTenant(t)
	c := f.checked(t, samldouble.Login{ObjectID: account.IDPSubject, Name: "Current", Groups: []string{accessGroup}})
	before, err := f.service.Audit.Head(t.Context())
	accessOK(t, err)
	return cell, c, before
}

func TestSplitSAMLFirstTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	account := store.SplitSAMLAccount{UserID: store.NewID("usr"), IDPTenant: accessDirectory,
		IDPSubject: accessGuest, State: store.SplitSAMLAccountEnabled}
	f := migrateSAMLFirstTenant(t, account, false)
	checkUnassigned := func() {
		t.Helper()
		q := samlReceiptSnapshot(t, f.service)
		defer q.Rollback()
		u, err := store.GetUserByIdentity(ctx, q, account.IDPTenant, account.IDPSubject)
		accessOK(t, err)
		access, err := storedAccess(ctx, q, u)
		accessOK(t, err)
		if u.ID != account.UserID || u.Role != store.RequestOnlyRole || u.DisplayName != "" || len(access) != 0 ||
			samlCount(t, q, `SELECT count(*) FROM users WHERE id=? AND directory_verified_ms IS NULL
				AND NOT EXISTS(SELECT 1 FROM tenant_members WHERE user_id=users.id)
				AND NOT EXISTS(SELECT 1 FROM verified_team_groups)
				AND NOT EXISTS(SELECT 1 FROM platform_verified_groups)
				AND NOT EXISTS(SELECT 1 FROM sessions)`, u.ID) != 1 {
			t.Fatal("migrated identity changed or retained directory authority")
		}
	}
	checkUnassigned()

	cell, c, before := f.firstTenantExchange(t, account)
	s := f.service
	// Existing accounts expose no choice after denial. Observe the actual
	// selection inside a rollback-only writer, not just the mapping table.
	tx, err := s.DB.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer tx.Rollback()
	projection, err := f.service.sessionProjection(ctx, tx)
	accessOK(t, err)
	accessOK(t, f.service.checkPlatformSAML(ctx, tx, c.cfg, c.flow, c.who))
	u, err := store.GetUserByIdentity(ctx, tx, c.who.Tenant, c.who.Subject)
	accessOK(t, err)
	facts := checkedSAMLFacts(c.who)
	accessOK(t, facts.problem)
	role, err := signInRole(ctx, tx, projection, facts.claims, "")
	accessOK(t, err)
	if projection != splitFirst || u.ID != account.UserID || role != authz.Operator {
		t.Fatal("signed answer did not resolve the migrated operator")
	}
	choice, err := c.fed.stagePlatformSAML(ctx, tx, projection, u, c.who, facts.claims, role, nil)
	if err != errSAMLCellRights || choice.userID != account.UserID || choice.Role != authz.Operator || choice.PlatformAdmin ||
		choice.ActiveTenantID != splitFirst || !slices.Equal(choice.TenantIDs, []string{splitFirst}) {
		t.Fatal("expected only first-tenant operator at the cell-rights boundary")
	}
	current, err := store.GetUserByIdentity(ctx, tx, c.who.Tenant, c.who.Subject)
	accessOK(t, err)
	if current.ID != account.UserID || current.Role != string(authz.Operator) || current.DisplayName != "Current" ||
		samlCount(t, tx, `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("wrong provisional identity or premature session")
	}
	groups, err := store.ListPlatformVerifiedGroups(ctx, tx, account.UserID)
	accessOK(t, err)
	want := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}
	if len(groups) != 1 || groups[0].DirectoryClaim != want || !groups[0].Verified.Equal(f.clk.Now()) {
		t.Fatal("candidate must contain only the freshly verified operator group")
	}
	accessOK(t, tx.Rollback())

	decision, err := c.decision(t)
	if err != errSAMLCellRights || decision.Guest != nil || len(decision.Deltas) != 1 {
		t.Fatal("expected a denied existing-account decision, not first-guest preparation")
	}
	d := decision.Deltas[0]
	if d.Target.SAMLCellGeneration != (SAMLCellGeneration{f.platformID, splitFirst, 1}) || d.Journal != samlJournalReady ||
		d.Change != samlAssigned || d.Before != (samlAssignment{}) || d.After != (samlAssignment{Role: authz.Operator}) {
		t.Fatal("wrong prior or current authority for the migrated account")
	}
	c.state(t, store.FlowFailed, entraid.Internal)
	checkUnassigned()
	rows := f.decisionRows(t, before, 2)
	checkSAMLIntent(t, rows[0], account.UserID, splitFirst, 1, "", "reconcile")
	if rows[1].Action != "session.sign_in" || rows[1].Outcome != audit.OutcomeDenied || rows[1].ObjectID != account.UserID ||
		rows[1].Detail["cell"] != "unreconciled" || samlCount(t, cell.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 {
		t.Fatal("expected an account-bound denial without tenant entry")
	}
}
