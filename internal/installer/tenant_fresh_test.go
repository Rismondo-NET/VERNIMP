package installer

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestFreshTenantPreparation(t *testing.T) {
	t.Parallel()
	dir, _ := testRelease(t, "amd64")
	args := []string{"install", "--release", dir, "--answers", answersPath}
	const answers = `{"prepare_tenant_service":true,"update_repository":""}`
	fixture := func() *fakeHost {
		h := fresh(t)
		for _, name := range []string{units[2], UpdaterService, UpdaterPath} {
			h.states[name] = unitState{active: "inactive", enabled: "disabled"}
		}
		giveAnswers(h, answers)
		return h
	}
	check := func(t *testing.T, h *fakeHost, out string) {
		t.Helper()
		if h.states[units[0]].active != "active" || !strings.Contains(out, "Automatic backups and updates are disabled") {
			t.Fatal("missing startup or maintenance warning")
		}
		for _, name := range []string{units[2], UpdaterService, UpdaterPath} {
			u := h.states[name]
			if u.active != "inactive" || u.enabled != "disabled" || slices.Contains(h.writes, "start "+name) || slices.Contains(h.writes, "enable "+name) {
				t.Fatal("maintenance started", name)
			}
		}
	}
	h := fixture()
	out, err := runHost(h, "", args...)
	require(t, err)
	check(t, h, out)
	wantAll(t, out, "Stop before signing in")
	out, err = runHost(h, "", "setup-link")
	require(t, err)
	wantAll(t, out, "Stop before signing in")
	if strings.Contains(out, "4. Sign in") {
		t.Fatal("tenant preparation suggested sign in")
	}
	for _, bad := range []string{`{"prepare_tenant_service":true}`, `{"prepare_tenant_service":true,"update_repository":"example/test"}`, `{"prepare_tenant_service":true,"update_repository":"","data_dir":"/srv/custom"}`} {
		x := fixture()
		giveAnswers(x, bad)
		if _, err := runHost(x, "", args...); err == nil || len(x.writes) != 0 {
			t.Fatal("unexpected install")
		}
	}
	x := fixture()
	x.states[units[2]] = unitState{active: "active", enabled: "enabled"}
	if _, err := runHost(x, "", args...); err == nil || x.states[units[0]].active == "active" {
		t.Fatal("active backup accepted")
	}
	stop := slices.Index(h.writes, "start "+units[0])
	if stop < 0 {
		t.Fatal("no server start")
	}
	x = fixture()
	x.fail = stop + 1
	if _, err := runHost(x, "", args...); !errors.Is(err, errInterrupt) {
		t.Fatal("interruption not reached", err)
	}
	x.fail = 0
	giveAnswers(x, `{"prepare_tenant_service":false}`)
	if _, err := runHost(x, "", args...); err == nil {
		t.Fatal("changed pending preparation")
	}
	out, err = runHost(x, "", args[:3]...)
	require(t, err)
	check(t, x, out)

	t.Run("retained after interruption", func(t *testing.T) {
		y := fixture()
		y.fail = stop + 1
		if _, err := runHost(y, "", args...); !errors.Is(err, errInterrupt) {
			t.Fatal("expected interruption before removal")
		}
		y.fail = 0
		_, err := runHost(y, "", "uninstall")
		require(t, err)
		giveAnswers(y, `{"prepare_tenant_service":false}`)
		if _, err := runHost(y, "", args...); err == nil {
			t.Fatal("lost preparation after removal")
		}
		out, err := runHost(y, "", args[:3]...)
		require(t, err)
		check(t, y, out)
		if y.initCount != 1 {
			t.Fatal("initialized twice after retained uninstall")
		}
	})
}
