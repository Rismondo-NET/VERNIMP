package store

import "testing"

// Migration 0014 keeps the sign-in settings of a server that has them, gives
// directory sessions an hour and lets changes of accounts be confirmed.
func TestMigration0014KeepsTheSignInSettings(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 13, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec := func(q string) {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,active,updated_ms) VALUES(1,3,'t','c','all',1,0)`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := GetSignInSettings(ctx, db.SQL())
	if err != nil || s.Version != 3 || s.TenantID != "t" || !s.Active || s.LocalSignIn != LocalSignInAll || s.SessionMinutes != DefaultSessionMinutes {
		t.Errorf("settings: %+v %v", s, err)
	}
	exec(`INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms) VALUES('f','s','b','administration',3,'pending',0,1)`)
}
