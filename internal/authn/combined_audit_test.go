package authn

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

// Pin the pre-split event stream, including details, not just the event count.
func TestCombinedAuditUnchanged(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t)
	u, pass := orderInstallAccount(t, s, authz.Admin)
	before, err := s.Audit.Head(ctx)
	accessOK(t, err)
	session, err := s.Login(ctx, u.Username, pass, "fixture")
	accessOK(t, err)
	other, err := s.CreateUser(ctx, u.ID, "fixture-reader", pass, authz.Viewer)
	accessOK(t, err)
	accessOK(t, s.Logout(ctx, session.Token, u.ID))
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT actor,action,object_type,object_id,outcome,detail FROM audit_log WHERE seq>? ORDER BY seq`, before.Seq)
	accessOK(t, err)
	defer rows.Close()
	for _, want := range [][6]string{
		{u.ID, "session.sign_in", "user", u.ID, "ok", `{"source":"fixture"}`},
		{u.ID, "user.created", "user", other.ID, "ok", `{"role":"viewer","username":"fixture-reader"}`},
		{u.ID, "session.sign_out", "user", u.ID, "ok", `{}`},
	} {
		if !rows.Next() {
			t.Fatal("missing combined event")
		}
		var got [6]string
		accessOK(t, rows.Scan(&got[0], &got[1], &got[2], &got[3], &got[4], &got[5]))
		if got != want {
			t.Fatalf("combined audit changed at %s", want[1])
		}
	}
	if rows.Next() {
		t.Fatal("unexpected combined audit event")
	}
	accessOK(t, rows.Err())
}
