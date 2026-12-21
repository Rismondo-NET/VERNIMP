package store

import "testing"

func initialEmptySAMLAccounts(t *testing.T) samlAccountStage {
	t.Helper()
	source, target, id, settings := samlStagePair(t)
	from := splitUsersReader(t, source)
	accounts, err := ReadSplitSAMLAccounts(t.Context(), from, id, cellTestDirectory, settings.TenantID)
	if err != nil || accounts == nil || len(accounts) != 0 {
		t.Fatal("expected a known empty external inventory")
	}
	platformOK(t, from.Rollback())
	return samlAccountStage{source: source, target: target, id: id, settings: settings, want: accounts}
}

func TestStageSplitSAMLEmptyAccounts(t *testing.T) {
	t.Parallel()
	f := initialEmptySAMLAccounts(t)
	f.stageSettings(t)
	unknown := f
	unknown.want = nil
	from, to := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, f.check(t, from, to))
	if unknown.check(t, from, to) != ErrConflict || f.checkAll(t, from, to) != ErrConflict {
		t.Fatal("accepted unknown inventory or missing locals")
	}
	for _, stage := range []samlAccountStage{f, unknown} {
		writer := inventoryTx(t, f.writerDB(t).SQL())
		if stage.stage(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 {
			t.Fatal("accepted an empty external write")
		}
		platformOK(t, writer.Rollback())
	}
	writer := inventoryTx(t, f.writerDB(t).SQL())
	if unknown.stageLocal(t, from, writer) != ErrConflict || transientChanges(t, writer) != 0 {
		t.Fatal("staged locals without inventory")
	}
	platformOK(t, writer.Rollback())
	writer = inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stageLocal(t, from, writer))
	if transientChanges(t, writer) != 6 || f.checkAll(t, from, writer) != ErrConflict {
		t.Fatal("unexpected local writes or accepted the writer as readback")
	}
	platformOK(t, writer.Rollback())
	from = f.checkedSource(t)
	writer = inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stageLocal(t, from, writer))
	platformOK(t, writer.Commit())
	from, fresh := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, f.checkAll(t, from, fresh))
	splitUsersCount(t, fresh, 6)
	if unknown.checkAll(t, from, fresh) != ErrConflict || f.check(t, from, fresh) != ErrConflict ||
		f.checkAll(t, from, to) != ErrConflict || f.checkAccess(t, from, fresh) != ErrConflict {
		t.Fatal("accepted unknown inventory or wrong stage after local commit")
	}
	seedSAMLAccounts(t, f.source)
	if f.checkAll(t, splitUsersReader(t, f.source), fresh) != ErrConflict {
		t.Fatal("missed new external accounts after local staging")
	}
	// Keep the unchanged source snapshot to isolate target drift.
	migrationFixtures(t, f.target, `UPDATE users SET display_name='changed' WHERE id='a'`)
	if f.checkAll(t, from, splitUsersReader(t, f.target)) != ErrConflict {
		t.Fatal("missed local projection drift")
	}
}

func TestStageSplitSAMLEmptyAccountsDrift(t *testing.T) {
	t.Parallel()
	f := initialEmptySAMLAccounts(t)
	f.stageSettings(t)
	prior := f.checkedSource(t)
	image := takeSplitImage(t, inactiveFixture{}, f.target)
	for name, change := range map[string]string{
		"locals":   splitUsersFixture,
		"external": samlFixtureUser,
		"index":    `DROP INDEX users_identity`,
		"settings": `UPDATE sign_in_settings SET version=version+1`,
		"trigger":  `CREATE TRIGGER extra AFTER INSERT ON users BEGIN SELECT 1; END`,
	} {
		t.Run(name, func(t *testing.T) {
			v := f
			v.target = openStoreImage(t, image.data)
			migrationFixtures(t, v.target, change)
			to := splitUsersReader(t, v.target)
			writer := inventoryTx(t, v.writerDB(t).SQL())
			if v.check(t, prior, to) != ErrConflict || v.stageLocal(t, prior, writer) != ErrConflict || transientChanges(t, writer) != 0 {
				t.Fatal("accepted a changed target with an empty external expectation")
			}
		})
	}
	f.target = openStoreImage(t, image.data)
	to := splitUsersReader(t, f.target)
	platformOK(t, f.check(t, prior, to))
	ctx := t.Context()
	platformOK(t, CreateUser(ctx, f.source.SQL(), User{ID: NewID("usr"), Role: "viewer", Created: T(2), Disabled: true,
		Username: cellTestDirectory + ":" + directoryTenant + ":" + directoryOther, IDPTenant: directoryTenant, IDPSubject: directoryOther}))
	fresh := splitUsersReader(t, f.source)
	got, err := ReadSplitSAMLAccounts(ctx, fresh, f.id, cellTestDirectory, f.settings.TenantID)
	if err != nil || len(got) != 1 || got[0].State != SplitSAMLAccountDisabled {
		t.Fatal("expected one disabled external account")
	}
	platformOK(t, f.check(t, prior, to))
	writer := inventoryTx(t, f.writerDB(t).SQL())
	if f.check(t, fresh, to) != ErrConflict || f.stageLocal(t, fresh, writer) != ErrConflict || transientChanges(t, writer) != 0 {
		t.Fatal("fresh check missed a new disabled external account")
	}
	// A detached directory name is an inventory error, not an empty result.
	migrationFixtures(t, f.source, `UPDATE users SET idp_tenant='',idp_subject='',retired=1`+samlAccountLast)
	detached := splitUsersReader(t, f.source)
	refuseSAMLAccounts(t, ctx, detached, f.id, cellTestDirectory, f.settings.TenantID)
	if f.check(t, detached, to) != ErrConflict {
		t.Fatal("accepted invalid inventory as empty")
	}
}
