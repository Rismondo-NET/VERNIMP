package store

import (
	"context"
	"database/sql"
	"testing"
)

func refuseSAMLStage(t *testing.T, source, target *sql.Tx, id string, s SignInSettings) {
	t.Helper()
	left, right := transientChanges(t, source), transientChanges(t, target)
	if StageSplitSAMLSettings(t.Context(), source, target, id, cellTestDirectory, s) != ErrConflict ||
		transientChanges(t, source) != left || transientChanges(t, target) != right {
		t.Fatal("expected SAML conflict without writes")
	}
}

func TestStageSplitSAMLSettingsTarget(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, target, id, s := samlStagePair(t)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	samlStagePrior(t, from, writer, id)
	for name, change := range map[string]string{
		"instance":     `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"published":    `UPDATE database_role SET preparing=0`,
		"combined":     `UPDATE database_role SET role='combined',preparing=0`,
		"updater":      `UPDATE platform_updates SET daily=1`,
		"policy":       `UPDATE access_policy SET grants_disabled=0`,
		"settings":     clearDirectoryFixture,
		"ldap":         clearLDAPFixture,
		"session":      splitUsersFixture + `;` + splitAccessSession,
		"flow":         splitAccessFlow,
		"account":      samlFixtureUser,
		"verification": splitUsersFixture + `; UPDATE users SET directory_verified_ms=1 WHERE id='a'`,
		"audit":        splitUpdateAudit + `(1,'system','platform.preparing','instance','fixture','ok','{}','','fixture')`,
		"registry": `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			VALUES('` + projectTenant + `','Default',1,'active',1,103,5,5)`,
		"missing-ca":       `DELETE FROM internal_ca`,
		"ca-binding":       `UPDATE internal_ca SET key_secret_id=(SELECT key_secret_id FROM console_certificate)`,
		"console-envelope": `UPDATE secrets SET ciphertext=randomblob(45) WHERE purpose='console-key'`,
		"probe":            `UPDATE secrets SET id='sec_000000000000000000000000' WHERE purpose='kek-check'`,
		"extra-key":        splitAuthorityOther,
		"dangling-ref": `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,account_key_secret_id)
			VALUES('ca','Fixture','','staging',1,'missing')`,
		"new-ref": `ALTER TABLE tenant_routes ADD COLUMN unexpected_secret_id TEXT`,
		"temp":    `CREATE TEMP VIEW sign_in_settings AS SELECT * FROM main.sign_in_settings`,
		"trigger": `CREATE TRIGGER unexpected BEFORE INSERT ON sign_in_settings BEGIN SELECT 1; END`,
		"column":  `ALTER TABLE sign_in_settings ADD COLUMN extra TEXT`,
		"fk":      `ALTER TABLE tenant_routes ADD COLUMN unexpected INTEGER REFERENCES sign_in_settings(id)`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := writer.ExecContext(ctx, `SAVEPOINT drift`)
			platformOK(t, err)
			defer func() {
				_, err := writer.ExecContext(ctx, `ROLLBACK TO drift; RELEASE drift`)
				platformOK(t, err)
			}()
			_, err = writer.ExecContext(ctx, change)
			platformOK(t, err)
			refuseSAMLStage(t, from, writer, id, s)
		})
	}
	platformOK(t, StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s))
}

func TestStageSplitSAMLSettingsSource(t *testing.T) {
	src, dst, id, s := samlStagePair(t)
	sourceImage := takeSplitImage(t, inactiveFixture{}, src)
	targetImage := takeSplitImage(t, inactiveFixture{}, dst)
	for name, tc := range map[string]struct {
		change string
		class  SplitSAMLCompatibility
	}{
		"absent":       {`DELETE FROM sign_in_settings`, SplitSAMLNotActive},
		"inactive":     {`UPDATE sign_in_settings SET active=0`, SplitSAMLNotActive},
		"oidc":         {`UPDATE sign_in_settings SET protocol='oidc'`, SplitSAMLNotActive},
		"pending":      {`UPDATE sign_in_settings SET pending_secret_id='fixture'`, SplitSAMLActiveMixed},
		"ldap":         {clearLDAPFixture, SplitSAMLActiveMixed},
		"other-issuer": {samlFixtureUser + `UPDATE users SET idp_tenant='` + directoryGroup + `' WHERE id='external'`, SplitSAMLActiveMixed},
		"marker":       {`UPDATE sign_in_settings SET tested_secret_id='saml:'||lower(hex(zeroblob(32)))`, SplitSAMLActiveBlocked},
		"flow":         {splitAccessFlow, SplitSAMLActiveBlocked},
		"admin":        {`UPDATE users SET disabled=1 WHERE role='admin'`, SplitSAMLActiveBlocked},
		"type":         {`UPDATE sign_in_settings SET login_label=x'41'`, SplitSAMLUnknown},
		"orphan":       {splitAuthorityOther, SplitSAMLActiveCandidate},
		"revision":     {`UPDATE sign_in_settings SET version=version+1`, SplitSAMLActiveCandidate},
	} {
		t.Run(name, func(t *testing.T) {
			source, target := openStoreImage(t, sourceImage.data), openStoreImage(t, targetImage.data)
			writer := inventoryTx(t, target.SQL())
			samlStagePrior(t, splitUsersReader(t, source), writer, id)
			migrationFixtures(t, source, tc.change)
			from := splitUsersReader(t, source)
			checkSAMLClass(t, from, id, tc.class)
			refuseSAMLStage(t, from, writer, id, s)
		})
	}
}

func TestStageSplitSAMLSettingsExpected(t *testing.T) {
	source, target, id, s := samlStagePair(t)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	samlStagePrior(t, from, writer, id)
	for name, change := range map[string]func(*SignInSettings){
		"inactive":     func(s *SignInSettings) { s.Active = false },
		"protocol":     func(s *SignInSettings) { s.Protocol = SignInProtocolOIDC },
		"tenant":       func(s *SignInSettings) { s.TenantID = directoryOther },
		"entity":       func(s *SignInSettings) { s.SAMLEntityID += "/" },
		"certificate":  func(s *SignInSettings) { s.SAMLSigningCertificate += "\n" },
		"label":        func(s *SignInSettings) { s.LoginLabel += " " },
		"version":      func(s *SignInSettings) { s.Version++ },
		"time":         func(s *SignInSettings) { s.Updated = T(10) },
		"precision":    func(s *SignInSettings) { s.Updated = s.Updated.Add(1) },
		"minutes":      func(s *SignInSettings) { s.SessionMinutes++ },
		"local":        func(s *SignInSettings) { s.LocalSignIn = LocalSignInAll },
		"roles":        func(s *SignInSettings) { s.Roles = &EntraRoles{AppRoles: true} },
		"client":       func(s *SignInSettings) { s.ClientID = directoryOther },
		"current":      func(s *SignInSettings) { s.SecretID = "fixture" },
		"pending":      func(s *SignInSettings) { s.PendingSecretID = "fixture" },
		"oidc-cert":    func(s *SignInSettings) { s.CertificatePEM = "inert" },
		"pending-cert": func(s *SignInSettings) { s.PendingCertificatePEM = "inert" },
		"tested":       func(s *SignInSettings) { s.Tested = T(0) },
		"test-id":      func(s *SignInSettings) { s.TestedSecretID = "fixture" },
		"subject":      func(s *SignInSettings) { s.TestedSubject = directoryOther },
		"redirect":     func(s *SignInSettings) { s.TestedRedirectURI = "https://fixture.invalid/" },
	} {
		t.Run(name, func(t *testing.T) {
			other := s
			change(&other)
			refuseSAMLStage(t, from, writer, id, other)
		})
	}
	platformOK(t, StageSplitSAMLSettings(t.Context(), from, writer, id, cellTestDirectory, s))
}

func TestStageSplitSAMLSettingsInputs(t *testing.T) {
	ctx := t.Context()
	source, target, id, s := samlStagePair(t)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	samlStagePrior(t, from, writer, id)
	platformOK(t, writer.Commit())
	live := inventoryTx(t, target.SQL())
	refuseSAMLStage(t, from, splitUsersReader(t, target), id, s)
	refuseSAMLStage(t, inventoryTx(t, source.SQL()), live, id, s)
	refuseSAMLStage(t, from, live, NewID("inst"), s)
	refuseSAMLStage(t, live, live, id, s)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	ended := splitUsersReader(t, source)
	platformOK(t, ended.Rollback())
	before := transientChanges(t, live)
	if StageSplitSAMLSettings(nil, from, live, id, cellTestDirectory, s) != ErrConflict ||
		StageSplitSAMLSettings(canceled, from, live, id, cellTestDirectory, s) != ErrConflict ||
		StageSplitSAMLSettings(ctx, nil, live, id, cellTestDirectory, s) != ErrConflict ||
		StageSplitSAMLSettings(ctx, from, nil, id, cellTestDirectory, s) != ErrConflict ||
		StageSplitSAMLSettings(ctx, ended, live, id, cellTestDirectory, s) != ErrConflict ||
		StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s) != ErrConflict ||
		StageSplitSAMLSettings(ctx, from, live, id, "local", s) != ErrConflict || transientChanges(t, live) != before {
		t.Fatal("invalid staging input or write")
	}
	for _, pragma := range []string{"ignore_check_constraints", "read_uncommitted", "defer_foreign_keys"} {
		_, err := live.ExecContext(ctx, `PRAGMA `+pragma+`=ON`)
		platformOK(t, err)
		refuseSAMLStage(t, from, live, id, s)
		_, err = live.ExecContext(ctx, `PRAGMA `+pragma+`=OFF`)
		platformOK(t, err)
	}
	platformOK(t, live.Rollback())
	conn, err := target.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	noFK, err := conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer noFK.Rollback()
	refuseSAMLStage(t, from, noFK, id, s)
	platformOK(t, noFK.Rollback())
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	platformOK(t, err)
}
