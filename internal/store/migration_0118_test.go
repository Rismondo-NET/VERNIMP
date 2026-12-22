package store

import "testing"

// A directory that was removed and set up again before the upgrade counted
// from 1 again. No page of the removed one may fit it afterwards.
func TestTenantLDAPMigrationMovesVersionPastTheLog(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		log  string
		want int64
	}{
		"set up again": {`('sign_in.configured','{"method":"ldap","configVersion":1}'),('sign_in.deactivated','{"method":"ldap","configVersion":7}'),
			('sign_in.removed','{"method":"ldap","configVersion":7}'),('sign_in.configured','{"method":"ldap","configVersion":2}'),('sign_in.configured','{"method":"oidc","configVersion":90}')`, 9},
		"without a log": {``, 2},
	} {
		t.Run(name, func(t *testing.T) {
			db := openReferenceAt(t, t.Context(), 117)
			defer db.Close()
			migrationFixtures(t, db, `INSERT INTO ldap_sign_in(id,version,config,session_minutes) VALUES(1,2,'{}',60)`)
			if tc.log != "" {
				migrationFixtures(t, db, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
					SELECT 1,'fixture',column1,'sign_in','ldap','ok',column2,'','' FROM (VALUES `+tc.log+`)`)
			}
			if err := db.migrate(t.Context()); err != nil {
				t.Fatal(err)
			}
			row, err := GetLDAPSignIn(t.Context(), db.SQL())
			if err != nil || row.Version != tc.want {
				t.Fatalf("version %d after the upgrade, want %d: %v", row.Version, tc.want, err)
			}
		})
	}
}
