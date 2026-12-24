package store

import "testing"

// TestPlatformTableClasses checks the schema against tableClasses. This test
// checks the independent conversion decision for every entry without a DB.
func TestSplitTablePlanComplete(t *testing.T) {
	if len(tableClasses) == 0 {
		t.Fatal("missing ownership classification")
	}
	counts := map[tableClass]int{}
	for name, class := range tableClasses {
		got, ok := SplitTablePlan(name)
		if !ok || got == 0 {
			t.Errorf("%s has no split plan", name)
			continue
		}
		counts[class]++
		switch class {
		case tenantOnly:
			if got != SplitKeepTenant && !(name == "verified_team_groups" && got == SplitDiscard) {
				t.Errorf("tenant-only %s would not stay in the original file", name)
			}
		case platformOnly:
			switch got {
			case SplitMovePlatform, SplitDiscard, SplitNewPlatform, SplitRequireEmpty:
			default:
				t.Errorf("invalid platform handling for %s: %d", name, got)
			}
		case everyFile:
			if got == SplitMovePlatform || got == SplitNewPlatform || got == SplitRequireEmpty {
				t.Errorf("platform-only treatment of shared table %s", name)
			}
		default:
			t.Errorf("unknown owner of %s", name)
		}
		for _, other := range []tableClass{tenantOnly, platformOnly, everyFile, 0, 255} {
			if other == class {
				continue
			}
			if d, accepted := splitTablePlan(name, other); accepted || d != 0 {
				t.Errorf("%s still accepted after ownership change to %d", name, other)
			}
		}
	}
	t.Logf("tenant only: %d; platform only: %d; every file: %d", counts[tenantOnly], counts[platformOnly], counts[everyFile])
}

func TestSplitTablePlanBoundaries(t *testing.T) {
	for want, names := range map[SplitDisposition][]string{
		SplitMovePlatform:  {"internal_ca", "console_certificate", "agent_console_address", "platform_updates", "server_settings", "sign_in_settings", "ldap_sign_in"},
		SplitDiscard:       {"bootstrap", "sessions", "sign_in_flows", "idempotent_answers", "platform_verified_groups", "verified_team_groups"},
		SplitNewPlatform:   {"tenants", "tenant_keys", "tenant_members", "tenant_role_mappings", "device_claims", "tenant_routes"},
		SplitRequireEmpty:  {"backup_sets", "backup_set_members", "tenant_networks", "console_permits", "console_keys", "listener_names", "shared_console_adoption"},
		SplitKeepTenant:    {"jobs", "journal", "steps", "split_attempts", "observations", "notification_renewals", "notification_renewal_bindings"},
		SplitDatabaseRole:  {"database_role"},
		SplitSchemaHistory: {"schema_migrations"},
		SplitSQLiteManaged: {"sqlite_sequence"},
		SplitInstance:      {"instance"},
		SplitUsers:         {"users"},
		SplitAudit:         {"audit_log"},
		SplitSecrets:       {"secrets"},
		SplitApprovals:     {"approvals"},
		SplitAlerts:        {"alerts", "alert_clearances"},
		SplitNotifications: {
			"notification_channels", "notification_secrets", "notification_rules", "notification_rule_channels",
			"notification_alert_state", "notification_alert_throttle", "notification_collected",
			"notification_deferred_alerts", "notification_outbox", "notification_reminders", "notification_silence",
		},
		SplitHeartbeat:    {"heartbeat_settings"},
		SplitMetrics:      {"metrics_access"},
		SplitSetup:        {"setup_guide"},
		SplitAccessPolicy: {"access_policy"},
		SplitReleaseHalts: {"production_agent_release_halts"},
	} {
		for _, name := range names {
			if got, ok := SplitTablePlan(name); !ok || got != want {
				t.Errorf("%s: disposition %d, want %d", name, got, want)
			}
		}
	}
}

func TestSplitTablePlanRejectsUnknown(t *testing.T) {
	for _, name := range []string{"", "users ", "USERS", "main.sessions", "tenant_future", "notification_future", "discovery_future", "sqlite_future"} {
		if got, ok := SplitTablePlan(name); ok || got != 0 {
			t.Errorf("unknown table %q received disposition %d", name, got)
		}
		// Even adding the name to one of the three ownership classes must
		// not imply conversion behavior. Do not mutate the shared class map.
		for _, class := range []tableClass{platformOnly, everyFile, tenantOnly} {
			if got, ok := splitTablePlan(name, class); ok || got != 0 {
				t.Errorf("unplanned table %q accepted for class %d", name, class)
			}
		}
	}
}
