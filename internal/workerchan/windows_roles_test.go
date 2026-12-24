package workerchan

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

func TestWindowsRolePolicy(t *testing.T) {
	c, _, p := newTestChannel(t)
	ctx := t.Context()
	offer := AgentPoll{Supported: true, WindowsPayloadVersion: "1.1.35", WindowsRoleReport: "local:iis+rdgw+rdp_listener"}
	poll := func() Lease {
		t.Helper()
		l, err := c.PollBinary(ctx, p, "0.1.32", "", offer)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if poll().WindowsRoles != "" {
		t.Fatal("unreviewed role override")
	}
	admit := func(*sql.Tx, Host) error { return nil }
	if _, err := c.SetMode(ctx, "admin", p.id, ModeDeliver, admit); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "LDAPS", "iis+bad", "ldaps+ldaps", "rdgw+iis", "iis+"} {
		if _, err := c.SetWindowsRoles(ctx, "admin", p.id, bad, "", offer.WindowsRoleReport, admit); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q accepted: %v", bad, err)
		}
	}
	denied := errors.New("approval missing")
	if _, err := c.SetWindowsRoles(ctx, "admin", p.id, "ldaps", "", offer.WindowsRoleReport, func(*sql.Tx, Host) error { return denied }); !errors.Is(err, denied) || poll().WindowsRoles != "" {
		t.Fatalf("missing approval %v", err)
	}
	h, err := c.SetWindowsRoles(ctx, "admin", p.id, "ldaps", "", offer.WindowsRoleReport, admit)
	if err != nil || !h.allowsWindowsRole("ldaps") || h.allowsWindowsRole("iis") || poll().WindowsRoles != "ldaps" {
		t.Fatalf("role change %v", err)
	}
	if _, err := c.SetWindowsRoles(ctx, "admin", p.id, "iis", "", offer.WindowsRoleReport, admit); !errors.Is(err, ErrConflict) {
		t.Fatal("stale policy")
	}
	offer.WindowsRoleReport = "managed:ldaps"
	poll()
	h, err = GetHost(ctx, c.DB.SQL(), p.id)
	if err != nil || h.WindowsRoleReport != "managed:ldaps" {
		t.Fatal("missing acknowledgement")
	}
	for _, report := range []string{"", "blocked"} {
		offer.WindowsRoleReport = report
		if poll().WindowsRoles != "" {
			t.Fatal("sent grant despite opt-out or downgrade")
		}
		h, err = GetHost(ctx, c.DB.SQL(), p.id)
		if err != nil || h.allowsWindowsRole("ldaps") {
			t.Fatal("role survived refusal")
		}
	}

	for _, report := range []string{"", "blocked"} {
		offer.WindowsRoleReport = report
		poll()
		if _, err := c.SetWindowsRoles(ctx, "admin", p.id, "iis", "ldaps", report, admit); !errors.Is(err, ErrConflict) {
			t.Fatal("cannot replace grants on a blocked or downgraded agent")
		}
	}
	// It can give up one of them or all. That holds when the local block ends.
	offer.WindowsRoleReport = "local:iis+rdgw+rdp_listener"
	poll()
	if _, err = c.SetWindowsRoles(ctx, "admin", p.id, "iis+ldaps", "ldaps", offer.WindowsRoleReport, admit); err != nil {
		t.Fatal(err)
	}
	offer.WindowsRoleReport = "blocked"
	poll()
	if _, err = c.SetWindowsRoles(ctx, "admin", p.id, "iis+rdgw", "iis+ldaps", "blocked", admit); !errors.Is(err, ErrConflict) {
		t.Fatalf("a blocked agent got a new role in exchange: %v", err)
	}
	if _, err = c.SetWindowsRoles(ctx, "admin", p.id, "iis", "iis+ldaps", "blocked", admit); err != nil {
		t.Fatal(err)
	}
	offer.WindowsRoleReport = "local:iis+rdgw+rdp_listener"
	if got := poll().WindowsRoles; got != "iis" {
		t.Fatalf("roles %q when the local block ended", got)
	}
	offer.WindowsRoleReport = "blocked"
	poll()
	if _, err = c.SetWindowsRoles(ctx, "admin", p.id, "-", "iis", "blocked", admit); err != nil {
		t.Fatal(err)
	}
	offer.WindowsRoleReport = "local:iis+rdgw+rdp_listener"
	if poll().WindowsRoles != "-" {
		t.Fatal("revoked role returned when the local block ended")
	}
}

func TestSharedWindowsRoles(t *testing.T) {
	for _, tc := range []struct {
		kind, option, value, roles string
		allowed                    bool
	}{
		{"sstp", SSTPOwnerOption, SSTPOwnerShared, "sstp", false},
		{"sstp", SSTPOwnerOption, SSTPOwnerOnly, "sstp", true},
		{"sstp", SSTPOwnerOption, SSTPOwnerShared, "iis+sstp", true},
		{"rds_role", "role", "RDWebAccess", "rds_role", false},
		{"rds_role", "role", "RDWebAccess", "iis+rds_role", true},
		{"rds_role", "role", "RDRedirector", "rds_role", false},
		{"rds_role", "role", "RDRedirector", "rdp_listener+rds_role", true},
		{"rds_role", "role", "RDPublishing", "rds_role", true},
	} {
		h := Host{WindowsRoles: tc.roles, WindowsRoleReport: "managed:" + tc.roles}
		b := Binding{Kind: tc.kind, Params: map[string]string{tc.option: tc.value}}
		if (h.CheckBindingPayload(b) == nil) != tc.allowed {
			t.Errorf("%s with %s", tc.value, tc.roles)
		}
	}
}

func TestWindowsLocalVetoSurvivesDowngrade(t *testing.T) {
	c, _, peer := newTestChannel(t)
	ctx := t.Context()
	for _, report := range []string{"blocked", "", "local:iis+rdgw+rdp_listener"} {
		version := "1.1.35"
		if report == "" {
			version = "1.1.34"
		}
		if _, err := c.PollBinary(ctx, peer, "0.1.32", "", AgentPoll{Supported: true, WindowsPayloadVersion: version, WindowsRoleReport: report}); err != nil {
			t.Fatal(err)
		}
		h, err := GetHost(ctx, c.DB.SQL(), peer.id)
		if err != nil || h.allowsWindowsRole("iis") != (report == "local:iis+rdgw+rdp_listener") {
			t.Fatalf("report %q did not preserve the local restriction: %v", report, err)
		}
	}
}

func TestHTTPSysAppRoleNeedsPayloadAndConsent(t *testing.T) {
	c, _, p := newTestChannel(t)
	ctx := t.Context()
	admit := func(*sql.Tx, Host) error { return nil }
	poll := func(payload, report string) Lease {
		t.Helper()
		l, err := c.PollBinary(ctx, p, "0.1.32", "", AgentPoll{Supported: true, WindowsPayloadVersion: payload, WindowsRoleReport: report})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	host := func() Host {
		t.Helper()
		h, err := GetHost(ctx, c.DB.SQL(), p.id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	const local = "local:iis+rdgw+rdp_listener"
	binding := httpSysAppBinding()
	poll("1.1.39", local)
	if _, err := c.SetMode(ctx, "admin", p.id, ModeDeliver, admit); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetWindowsRoles(ctx, "admin", p.id, "http_sys_app+iis", "", local, admit); !errors.Is(err, ErrConflict) {
		t.Fatalf("an older agent was granted a role it does not know: %v", err)
	}
	if err := host().CheckBindingPayload(binding); cause.Of(err).Code != cause.HTTPSysAppPayloadRequired {
		t.Fatalf("older agent: %v", err)
	}
	poll("1.1.40", local)
	if err := host().CheckBindingPayload(binding); cause.Of(err).Code != "worker_role_consent_required" {
		t.Fatalf("local rules without the role: %v", err)
	}
	poll("1.1.40", "local:http_sys_app+iis+rdgw+rdp_listener")
	if err := host().CheckBindingPayload(binding); err != nil {
		t.Fatalf("local consent: %v", err)
	}
	poll("1.1.40", local)
	if _, err := c.SetWindowsRoles(ctx, "admin", p.id, "http_sys_app+iis", "", local, admit); err != nil {
		t.Fatal(err)
	}
	if got := poll("1.1.40", "managed:http_sys_app+iis").WindowsRoles; got != "http_sys_app+iis" {
		t.Fatalf("roles for a current agent: %q", got)
	}
	if err := host().CheckBindingPayload(binding); err != nil {
		t.Fatal(err)
	}
	// After a downgrade the agent gets only what it understands.
	if got := poll("1.1.39", "managed:iis").WindowsRoles; got != "iis" {
		t.Fatalf("roles for a downgraded agent: %q", got)
	}
	if err := host().CheckBindingPayload(binding); cause.Of(err).Code != cause.HTTPSysAppPayloadRequired {
		t.Fatalf("downgraded agent: %v", err)
	}
	poll("1.1.40", "managed:http_sys_app+iis")
	if _, err := c.SetWindowsRoles(ctx, "admin", p.id, "http_sys_app", "http_sys_app+iis", "managed:http_sys_app+iis", admit); err != nil {
		t.Fatal(err)
	}
	if got := poll("1.1.39", "managed:-").WindowsRoles; got != "-" {
		t.Fatalf("a single unknown role must become none, got %q", got)
	}
}

func TestServiceWindowsRolesHeader(t *testing.T) {
	for _, tc := range []struct{ report, services, want string }{
		{"managed:iis", "sql_server+sql_server_restart", "managed:iis+sql_server+sql_server_restart"},
		{"managed:-", "sql_server", "managed:sql_server"},
		{"local:http_sys_app+iis+rdgw", "sql_server", "local:http_sys_app+iis+rdgw+sql_server"},
		{"blocked", "sql_server", ""},
		{"", "sql_server", ""},
		{"managed:iis", "", ""},
		{"managed:iis", "-", ""},
		{"managed:iis", "ldaps", ""},
		{"managed:iis", "sql_server_restart+sql_server", ""},
		{"managed:sql_server", "sql_server", ""},
	} {
		got, err := AddServiceWindowsRoles(tc.report, tc.services)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%q and %q: %q, %v", tc.report, tc.services, got, err)
		}
	}
}

// Every service is refused on an agent that does not know it. The service and its
// restart are allowed only by the console, never by the host's own rules.
func TestServiceRolesNeedPayloadAndTheRestartItsOwnGrant(t *testing.T) {
	for kind, target := range serviceTargets() {
		b := Binding{Kind: kind}
		both := []string{HTTPSysAppBinding, kind}
		slices.Sort(both)
		granted := strings.Join(both, "+")
		old := Host{WindowsPayloadVersion: "1.1.40", AgentUpdateSupported: true, WindowsRoles: granted}
		if err := old.checkKnownKind(b); cause.Of(err).Code != cause.ServiceTargetPayloadRequired {
			t.Errorf("%s on an older agent: %v", kind, err)
		}
		if got := old.rolesForPayload(); got != "http_sys_app" {
			t.Errorf("%s: an older agent was sent %q", kind, got)
		}
		current := old
		current.WindowsPayloadVersion = target.firstPayload()
		current.WindowsRoleReport = "managed:" + granted
		if err := current.checkKnownKind(b); err != nil || current.rolesForPayload() != granted {
			t.Errorf("%s on a current agent: %v, %q", kind, err, current.rolesForPayload())
		}
		if !current.allowsWindowsRole(kind) || current.RestartsService(kind) {
			t.Errorf("%s: the certificate grant and the restart grant are not separate", kind)
		}
		current.WindowsRoles += "+" + kind + restartRole
		if current.RestartsService(kind) != target.restarts {
			t.Errorf("%s: restart grant", kind)
		}
		for _, report := range []string{"", "local:iis", "local:iis+" + kind, "local:" + kind + "+" + kind + restartRole} {
			local := Host{WindowsPayloadVersion: target.firstPayload(), AgentUpdateSupported: true, WindowsRoleReport: report}
			if local.allowsWindowsRole(kind) || local.RestartsService(kind) {
				t.Errorf("%s: allowed by the host's own rules %q", kind, report)
			}
			if err := local.CheckBindingPayload(b); cause.Of(err).Code != "worker_role_consent_required" {
				t.Errorf("%s with the host's own rules %q: %v", kind, report, err)
			}
		}
	}
}

func TestExtraWindowsRolesHeader(t *testing.T) {
	for _, tc := range []struct{ report, extra, want string }{
		{"managed:iis", "http_sys_app", "managed:http_sys_app+iis"},
		{"managed:-", "http_sys_app", "managed:http_sys_app"},
		{"local:iis+rdgw+rdp_listener", "http_sys_app", "local:http_sys_app+iis+rdgw+rdp_listener"},
		{"blocked", "http_sys_app", ""},
		{"", "http_sys_app", ""},
		{"managed:iis", "", ""},
		{"managed:iis", "ldaps", ""},
		{"managed:iis", "http_sys_app+ldaps", ""},
		{"managed:http_sys_app+iis", "http_sys_app", ""},
		{"managed:other", "http_sys_app", ""},
	} {
		got, err := AddExtraWindowsRoles(tc.report, tc.extra)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%q and %q: %q, %v", tc.report, tc.extra, got, err)
		}
	}
}
