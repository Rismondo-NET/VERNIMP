package workerchan

import (
	"database/sql"
	"errors"
	"testing"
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
	if _, err = c.SetWindowsRoles(ctx, "admin", p.id, "-", "ldaps", "blocked", admit); err != nil {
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
