package app

import (
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Each state of the update service has one entry, and the entry names a way on.
func TestConversionUpdaterStates(t *testing.T) {
	t.Parallel()
	const version = "0.1.40"
	for name, c := range map[string]struct {
		status updates.Status
		err    error
		want   string
	}{
		"never updated":      {err: fs.ErrNotExist},
		"unreadable":         {err: fs.ErrPermission, want: "updater_status_unreadable"},
		"idle":               {status: updates.Status{Installed: version, State: updates.Current}},
		"failed and undone":  {status: updates.Status{Installed: version, State: updates.Failed, Cause: "download"}},
		"stopped halfway":    {status: updates.Status{Installed: version, State: updates.Recovery, Cause: "x"}, want: "updater_recovery"},
		"installed by hand":  {status: updates.Status{Installed: "0.1.39", State: updates.Current}, want: "updater_status_unreadable"},
		"failed then manual": {status: updates.Status{Installed: "0.1.39", State: updates.Failed}, want: "updater_status_unreadable"},
		"installing":         {status: updates.Status{Installed: "0.1.39", State: updates.Installing}, want: "update_running"},
		"prepared":           {status: updates.Status{Installed: version, State: updates.Prepared}, want: "update_running"},
	} {
		if got := conversionUpdater(c.status, c.err, version); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestConversionNamesAnUpdateOnce(t *testing.T) {
	t.Parallel()
	entry := func(codes ...string) (out []httpapi.ConversionBlocker) {
		for _, c := range codes {
			out = append(out, conversionBlocker(c))
		}
		return
	}
	got := withHostBlockers(entry("update_running", "updater_waiting"), entry("update_prepared", "work_pending"))
	var actions []string
	for _, b := range got {
		actions = append(actions, b.Code)
	}
	if !slices.Equal(actions, []string{"updater_waiting", "update_pending", "work_pending"}) || !strings.HasPrefix(got[1].Action, "Install or cancel") {
		t.Fatal(got)
	}
}

func TestConversionNamesTheFilesInTheWay(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if got := splitRemnants(dir); len(got) != 0 {
		t.Fatal(got)
	}
	want := filepath.Join(dir, "platform.db")
	splitCheck(t, os.WriteFile(want, nil, 0600))
	if got := splitRemnants(dir); !slices.Equal(got, []string{want}) {
		t.Fatal(got)
	}
}

// An account that cannot be carried over is named, and each action the entry
// offers clears it. An old sign-in attempt whose certificate is gone is no
// obstacle at all.
func TestConversionAccountsHaveAWayOut(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	defer func() { splitCheck(t, a.Close()) }()
	pw := vault.SecretString(store.NewID("test"))
	defer pw.Zero()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", pw)
	splitCheck(t, err)
	session, err := a.Auth.Login(ctx, "admin", pw, splitLoginSource)
	splitCheck(t, err)
	check := func(want ...string) {
		t.Helper()
		var names []string
		for _, b := range a.checkConsoleOrder(ctx, s.cfg, session.Token, &consoleOrder{Admin: session.User.ID}, vault.Secret{}).Blockers {
			if b.Code != "directory_accounts" {
				t.Fatalf("unexpected entry %s %v", b.Code, b.Objects)
			}
			for _, o := range b.Objects {
				names = append(names, o.Label)
			}
		}
		if !slices.Equal(names, want) {
			t.Fatalf("listed %v, want %v", names, want)
		}
	}
	now := a.Service.Clock.Now()
	splitCheck(t, store.CreateSignInFlow(ctx, a.DB.SQL(), store.SignInFlow{ID: "sfl_old", StateHash: "a", BindingHash: "b", Purpose: "sign_in",
		CredentialID: "sec_replaced", State: "failed", Created: now, Expires: now}))
	check()

	accounts := map[string]string{}
	for _, name := range []string{"first", "second"} {
		u, err := a.Auth.CreateUser(ctx, session.User.ID, name, pw, "viewer")
		splitCheck(t, err)
		accounts[name] = u.ID
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE users SET password_hash='older-format' WHERE id=?`, u.ID)
		splitCheck(t, err)
	}
	check("first", "second")
	change := func(action, name string) {
		t.Helper()
		_, err := a.Auth.ChangeLocal(ctx, session.User, session.Token, action, accounts[name], "", pw, func(*sql.Tx, bool) error { return nil })
		splitCheck(t, err)
	}
	change(authn.ResetPassword, "first")
	check("second")
	change(authn.RetireAccount, "second")
	change(authn.DeleteAccount, "second")
	check()
}
