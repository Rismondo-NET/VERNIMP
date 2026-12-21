package authn

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestMigrationAccessNamedRoot(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t)
	q := s.DB.SQL()
	root, password := orderInstallAccount(t, s, authz.Admin)
	other, err := s.CreateUser(ctx, root.ID, "another-admin", password, authz.Admin)
	accessOK(t, err)
	viewer, _ := orderInstallAccount(t, s, authz.Viewer)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	cfg.Active = false
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	preparing(t, s)
	prepare := func(actor string) error { return s.PrepareMigrationAccess(ctx, "first", "First", actor) }
	accessOK(t, store.SetUserDisabled(ctx, q, root.ID, true))
	for _, actor := range []string{"", "missing", viewer.ID, root.ID} {
		if err := prepare(actor); err == nil {
			t.Fatal("accepted ineligible administrator")
		}
		tenants, err := store.ListTenants(ctx, q)
		accessOK(t, err)
		if len(tenants) != 0 {
			t.Fatal("partial projection")
		}
	}
	accessOK(t, store.SetUserDisabled(ctx, q, root.ID, false))
	accessOK(t, prepare(root.ID))
	if !errors.Is(prepare(other.ID), store.ErrConflict) {
		t.Fatal("accepted existing projection")
	}
	members, err := store.ListTenantMembers(ctx, q, store.PlatformTarget)
	accessOK(t, err)
	if len(members) != 1 || members[0].UserID != root.ID || members[0].Role != string(authz.Admin) {
		t.Fatal("wrong root grant")
	}
	mappings, err := store.ListTenantRoleMappings(ctx, q, store.PlatformTarget)
	accessOK(t, err)
	if len(mappings) != 0 {
		t.Fatal("directory granted platform access")
	}
	mappings, err = store.ListTenantRoleMappings(ctx, q, "first")
	accessOK(t, err)
	if len(mappings) != 4 {
		t.Fatal("lost default mappings")
	}
	members, err = store.ListTenantMembers(ctx, q, "first")
	accessOK(t, err)
	want := map[string]string{root.ID: root.Role, other.ID: other.Role, viewer.ID: viewer.Role}
	for _, m := range members {
		if want[m.UserID] != m.Role {
			t.Fatal("changed default role")
		}
		delete(want, m.UserID)
	}
	if len(want) != 0 {
		t.Fatal("lost default membership")
	}
	var n int
	accessOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='access.prepared' AND actor=? AND object_id='first'`, root.ID).Scan(&n))
	if n != 1 {
		t.Fatal("missing preparation audit")
	}
}
