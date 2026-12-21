package store

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

// Only the last external row is disabled. The other four remain valid.
const samlAccountLast = ` WHERE idp_subject<>'' AND disabled=1`

func checkSAMLAccountRefusal(t *testing.T, image []byte, id, setup string, candidate bool, args ...any) {
	t.Helper()
	db := openStoreImage(t, image)
	migrationFixtures(t, db, `PRAGMA ignore_check_constraints=ON; `+setup+`; PRAGMA ignore_check_constraints=OFF`, args...)
	tx := splitUsersReader(t, db)
	before := transientChanges(t, tx)
	class, err := CheckSplitSAMLCompatibility(t.Context(), tx, id, cellTestDirectory)
	if (class == SplitSAMLActiveCandidate && err == nil) != candidate {
		t.Fatal("unexpected fixture classification")
	}
	refuseSAMLAccounts(t, t.Context(), tx, id, cellTestDirectory, directoryTenant)
	if transientChanges(t, tx) != before {
		t.Fatal("rejected inventory changed its source")
	}
}

func TestReadSplitSAMLAccountsDrift(t *testing.T) {
	// These changes still pass the shared aggregate checks.
	db, id, _ := samlAccountSource(t)
	image := takeSplitImage(t, inactiveFixture{}, db)
	const last = samlAccountLast
	for name, setup := range map[string]string{
		"user-id":       `UPDATE users SET id='zzz'` + last,
		"uppercase-id":  `UPDATE users SET id='usr_fffffffffffffffffffffffA'` + last,
		"login-key":     `UPDATE users SET username=upper(username)` + last,
		"login-blob":    `UPDATE users SET username=CAST(username AS BLOB)` + last,
		"login-subject": `UPDATE users SET idp_subject='` + directoryGroup + `'` + last,
		"detached-name": `UPDATE users SET idp_tenant='',idp_subject='',retired=1` + last,
		"created":       `UPDATE users SET created_ms=0.5` + last,
		"display-blob":  `UPDATE users SET display_name=zeroblob(0)` + last,
		"display-nul":   `UPDATE users SET display_name=char(0)` + last,
	} {
		t.Run(name, func(t *testing.T) { checkSAMLAccountRefusal(t, image.data, id, setup, true) })
	}
}

func TestReadSplitSAMLAccountsGate(t *testing.T) {
	db, id, _ := samlAccountSource(t)
	image := takeSplitImage(t, inactiveFixture{}, db)
	const last = samlAccountLast
	for name, setup := range map[string]string{
		"inactive":        `UPDATE sign_in_settings SET active=0`,
		"missing":         `DELETE FROM sign_in_settings`,
		"other-protocol":  `UPDATE sign_in_settings SET protocol='oidc'`,
		"unknown":         `UPDATE sign_in_settings SET protocol='unknown'`,
		"mixed":           `UPDATE sign_in_settings SET client_id='fixture'`,
		"ldap":            clearLDAPFixture,
		"test-marker":     `UPDATE sign_in_settings SET tested_ms=1`,
		"no-local-admin":  `UPDATE users SET disabled=1 WHERE idp_subject=''`,
		"users-layout":    `ALTER TABLE users ADD COLUMN extra TEXT`,
		"issuer-disabled": `UPDATE users SET idp_tenant='` + directoryGroup + `',username=replace(username,idp_tenant,'` + directoryGroup + `')` + last,
		"tenant-missing":  `UPDATE users SET idp_tenant=''` + last,
		"subject-missing": `UPDATE users SET idp_subject=''` + last,
		"subject-case":    `UPDATE users SET idp_subject=upper(idp_subject),username=replace(username,idp_subject,upper(idp_subject))` + last,
		"subject-zero":    `UPDATE users SET idp_subject=?` + last,
		"subject-blob":    `UPDATE users SET idp_subject=CAST(idp_subject AS BLOB)` + last,
		"duplicate":       `DROP INDEX users_identity; UPDATE users SET idp_subject=(SELECT idp_subject FROM users WHERE idp_subject<>'' AND disabled=0 LIMIT 1)` + last,
		"login":           `UPDATE users SET idp_login='fixture'` + last,
		"credential":      `UPDATE users SET password_hash=hex(randomblob(12))` + last,
		"retired":         `UPDATE users SET retired=1` + last,
		"disabled":        `UPDATE users SET disabled=2` + last,
		"unknown-role":    `UPDATE users SET role='other'` + last,
		"mixed-flags":     `UPDATE users SET role='viewer',team_only=1,request_only=1` + last,
	} {
		t.Run(name, func(t *testing.T) {
			var args []any
			if name == "subject-zero" {
				args = []any{idfixture.UUID(0)}
			}
			checkSAMLAccountRefusal(t, image.data, id, setup, false, args...)
		})
	}
}
