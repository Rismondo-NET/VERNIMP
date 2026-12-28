package app

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// fillInstallation adds one invented row to every table that conversion carries
// into the default tenant and that is still empty. It reads the columns, keys
// and allowed values from the schema itself, so that a table added later is
// part of every conversion test without anyone thinking of it. A table whose
// rules it cannot satisfy fails the test and needs an entry in filledColumns.
func fillInstallation(t *testing.T, ctx context.Context, q store.Querier, keys *keystore.Keystore) []string {
	t.Helper()
	var tables []string
	for _, name := range tableNames(t, ctx, q) {
		if plan, ok := store.SplitTablePlan(name); ok && slices.Contains([]store.SplitDisposition{store.SplitKeepTenant, store.SplitAlerts,
			store.SplitNotifications, store.SplitHeartbeat, store.SplitMetrics, store.SplitSetup, store.SplitAccessPolicy, store.SplitReleaseHalts, store.SplitApprovals}, plan) && name != "split_attempts" {
			tables = append(tables, name)
		}
	}
	splitCheck(t, fillTable(t, ctx, q, keys, "ca_profiles"))
	fillIssuingCAs(t, ctx, q, keys)
	splitCheck(t, fillTable(t, ctx, q, keys, "certificates", "id", "certificates_other", "name", "other"))
	splitCheck(t, fillTable(t, ctx, q, keys, "certificates"))
	splitCheck(t, fillTable(t, ctx, q, keys, "connection_profiles"))
	failed := map[string]error{}
	for progress := true; progress; {
		progress = false
		for _, name := range tables {
			if _, tried := failed[name]; !tried && !emptyTable(t, ctx, q, name) {
				continue
			}
			if !emptyTable(t, ctx, q, name) {
				continue
			}
			if err := fillTable(t, ctx, q, keys, name); err != nil {
				failed[name] = err
				continue
			}
			delete(failed, name)
			progress = true
		}
	}
	for name, err := range failed {
		t.Errorf("no row for %s: %v", name, err)
	}
	return tables
}

// fillIssuingCAs creates an active root with a prepared successor and a
// subordinate that waits for its signed certificate. Their keys are genuine,
// because the check and the backup both prove them.
func fillIssuingCAs(t *testing.T, ctx context.Context, q store.Querier, keys *keystore.Keystore) {
	t.Helper()
	authority := &issuingca.Authority{Keys: keys, Clock: keys.Clock}
	policy := issuingca.Policy{IssuerURL: "http://ca.example.test/1.crt", CRLURL: "http://ca.example.test/1.crl"}
	policy.SetDefaults("Example CA")
	key := func() issuingca.PreparedCAKey {
		prepared, err := authority.PrepareCAKey(policy.KeyPolicy)
		splitCheck(t, err)
		return prepared
	}
	profile := func(id string) store.CAProfile {
		return store.CAProfile{ID: id, Name: id, Environment: store.EnvLab, Source: "vernimp", Status: "ok", Created: keys.Clock.Now()}
	}
	splitCheck(t, authority.CreateRoot(ctx, q, profile("ca_root"), policy))
	splitCheck(t, authority.ActivateRoot(ctx, q, "ca_root", key()))
	_, err := authority.PrepareRootActivation(ctx, q, "ca_root", issuingca.Renewal{ExpectedGeneration: 1,
		IssuerURL: "http://ca.example.test/2.crt", CRLURL: "http://ca.example.test/2.crl"}, key())
	splitCheck(t, err)
	splitCheck(t, authority.CreateSubordinate(ctx, q, profile("ca_subordinate"), policy, key()))
}

func tableNames(t *testing.T, ctx context.Context, q store.Querier) []string {
	t.Helper()
	rows, err := q.QueryContext(ctx, `SELECT name FROM main.sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	splitCheck(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		splitCheck(t, rows.Scan(&name))
		out = append(out, name)
	}
	splitCheck(t, rows.Err())
	return out
}

func emptyTable(t *testing.T, ctx context.Context, q store.Querier, name string) bool {
	t.Helper()
	var empty bool
	splitCheck(t, q.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main."`+name+`")`).Scan(&empty))
	return empty
}

func fillTable(t *testing.T, ctx context.Context, q store.Querier, keys *keystore.Keystore, table string, set ...any) error {
	t.Helper()
	values := maps.Clone(filledColumns[table])
	if values == nil {
		values = map[string]any{}
	}
	for i := 0; i < len(set); i += 2 {
		values[set[i].(string)] = set[i+1]
	}
	type key struct {
		parent, from, to string
		id               int
	}
	var foreign []key
	rows, err := q.QueryContext(ctx, `SELECT id,"table","from",coalesce("to",'') FROM pragma_foreign_key_list(?)`, table)
	splitCheck(t, err)
	for rows.Next() {
		var k key
		splitCheck(t, rows.Scan(&k.id, &k.parent, &k.from, &k.to))
		foreign = append(foreign, k)
	}
	splitCheck(t, rows.Close())
	for _, k := range foreign {
		if _, set := values[k.from]; set || k.parent == table || k.parent == "secrets" {
			continue
		}
		to := k.to
		if to == "" {
			splitCheck(t, q.QueryRowContext(ctx, `SELECT name FROM pragma_table_info(?) WHERE pk=1`, k.parent).Scan(&to))
		}
		var value any
		if err := q.QueryRowContext(ctx, `SELECT "`+to+`" FROM main."`+k.parent+`" ORDER BY rowid LIMIT 1`).Scan(&value); err == nil {
			values[k.from] = value
		}
	}
	var definition string
	splitCheck(t, q.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?`, table).Scan(&definition))
	rows, err = q.QueryContext(ctx, `SELECT name,upper(type),"notnull",dflt_value IS NOT NULL,pk FROM pragma_table_info(?)`, table)
	splitCheck(t, err)
	for rows.Next() {
		var name, kind string
		var required, defaulted bool
		var pk int
		splitCheck(t, rows.Scan(&name, &kind, &required, &defaulted, &pk))
		if _, set := values[name]; set || defaulted || !required && pk == 0 {
			continue
		}
		allowed := regexp.MustCompile(`(?is)\b` + name + `\s+IN\s*\(\s*('([^']*)'|\d+)`).FindStringSubmatch(definition)
		switch {
		case strings.HasSuffix(name, "secret_id"):
			values[name] = ""
		case allowed != nil && allowed[1][0] == '\'':
			values[name] = allowed[2]
		case kind == "INTEGER":
			values[name] = int64(1)
		case kind == "BLOB":
			values[name] = bytes.Repeat([]byte{1}, 32)
		case strings.HasSuffix(name, "id") || pk != 0:
			values[name] = table + "_1"
		case slices.Contains(listColumns, name):
			values[name] = "[]"
		case slices.Contains(objectColumns, name) || strings.Contains(definition, "json_valid("+name+")"):
			values[name] = "{}"
		default:
			values[name] = "example"
		}
	}
	splitCheck(t, rows.Close())
	for name, value := range values {
		if query, ok := value.(stored); ok {
			var found any
			if err := q.QueryRowContext(ctx, string(query)).Scan(&found); err != nil {
				return err
			}
			values[name] = found
		}
	}
	for name, value := range values {
		if s, ok := value.(sealed); ok {
			if s.column != "" {
				s.object = values[s.column].(string)
			}
			id, err := keys.Put(ctx, q, s.object, s.purpose, vault.SecretString(store.NewID("example")))
			splitCheck(t, err)
			values[name] = id
		}
	}
	var columns, marks []string
	var args []any
	for name, value := range values {
		columns, marks, args = append(columns, `"`+name+`"`), append(marks, "?"), append(args, value)
	}
	if _, err := q.ExecContext(ctx, fmt.Sprintf(`INSERT INTO main."%s"(%s) VALUES(%s)`, table, strings.Join(columns, ","), strings.Join(marks, ",")), args...); err != nil {
		return fmt.Errorf("%w: %v", err, values)
	}
	return nil
}

// Columns that hold a JSON document of the product.
var (
	objectColumns = []string{"facts", "input", "operation", "params", "payload", "policy", "result", "selection", "settings", "spec"}
	listColumns   = []string{"allowed_names", "allowed_suffixes", "contacts", "expected_issuers", "identifiers", "names", "results", "thresholds"}
)

// A value that the database holds already, read by a query.
type stored string

// A new credential, sealed for the row's own column or for a fixed object.
type sealed struct{ column, object, purpose string }

// What the schema or the product enforces beyond single columns.
var filledColumns = map[string]map[string]any{
	"acmes_eab":        {"secret_id": sealed{column: "id", purpose: "acme-server-eab"}},
	"alert_clearances": {"revision": strings.Repeat("a", 64)},
	"certificates": {"ca_profile_id": "ca_root",
		"template_id": stored("SELECT id FROM main.certificate_templates WHERE ca_profile_id='ca_root' ORDER BY id LIMIT 1"),
		"template_version_id": stored(`SELECT id FROM main.certificate_template_versions
			WHERE template_id=(SELECT id FROM main.certificate_templates WHERE ca_profile_id='ca_root' ORDER BY id LIMIT 1) ORDER BY version DESC LIMIT 1`)},
	"certificate_revisions": {"original_id": "certificates_1", "revision_id": "certificates_other"},
	"connection_profiles": {"id": "connection_profiles_1", "host": "connection_profiles_1", "port": 0, "credential_certificate_pem": "example",
		"auth_secret_id": sealed{column: "id", purpose: "certificate_assertion"}},
	"delivery_blackouts":              {"ends_ms": 2},
	"device_request_proposals":        {"selection": strings.Repeat("b", 64)},
	"discovery_ct_watches":            {"fallback_source_id": nil},
	"discovery_ssh_hosts":             {"key_secret_id": sealed{column: "id", purpose: "discovery-ssh-key"}, "host_key_kind": "ssh-rsa", "settings": `{"name":"Inventory"}`},
	"dns_profiles":                    {"credential_secret_id": sealed{column: "id", purpose: "dns-credential"}},
	"host_certificate_choices":        {"value": strings.Repeat("d", 64), "watch": 0},
	"issuing_ca_crl_failures":         {"ca_profile_id": "ca_root", "key_secret_id": issuingKey},
	"issuing_ca_crl_restore_margin":   {"key_secret_id": issuingKey},
	"issuing_ca_versions":             {"key_secret_id": issuingKey},
	"manual_certificate_requests":     {"version_id": nil, "key_secret_id": sealed{column: "id", purpose: "certificate-key"}},
	"notification_secrets":            {"field": "token", "secret_id": sealed{column: "channel_id", purpose: "notification_token"}},
	"pending_connection_certificates": {"connection_id": "connection_profiles_1", "secret_id": sealed{object: "connection_profiles_1", purpose: "certificate_assertion"}},
	"scep_credentials":                {"kind": "challenge", "secret_id": sealed{column: "id", purpose: "scep-challenge"}},
	"scep_device_proofs":              {"mark": strings.Repeat("A", 26)},
	"secret_stores":                   {"credential_secret_id": sealed{column: "id", purpose: "secret-store-sign-in"}},
	"secret_store_credentials":        {"secret_id": stored("SELECT credential_secret_id FROM main.dns_profiles LIMIT 1"), "fields": "[]"},
	"team_member_sources":             {"source": "local", "principal": stored("SELECT id FROM main.users WHERE idp_subject='' ORDER BY rowid LIMIT 1")},
	"worker_bulk_codes":               {"digest": strings.Repeat("c", 64)},
	"worker_hosts":                    {"enrollment_method": "bulk", "connection_id": nil},
	"worker_operations":               {"password_secret_id": sealed{column: "id", purpose: "worker-pfx-password"}},
}

const issuingKey = stored("SELECT key_secret_id FROM main.issuing_ca_generations LIMIT 1")

func TestFillInstallation(t *testing.T) {
	s := newInitializedSite(t)
	a := s.open()
	defer func() { splitCheck(t, a.Close()) }()
	ctx := t.Context()
	splitCheck(t, store.CreateUser(ctx, a.DB.SQL(), store.User{ID: store.NewID("usr"), Username: "admin", Role: "admin", Created: s.clk.Now()}))
	var broken []string
	splitCheck(t, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		names := fillInstallation(t, ctx, tx, a.Keys)
		t.Log(len(names))
		var hostName string
		splitCheck(t, tx.QueryRowContext(ctx, "SELECT owner_name FROM ("+splitSecretOwners+") WHERE purpose='discovery-ssh-key'").Scan(&hostName))
		if hostName != "Inventory" {
			t.Fatalf("SSH key owner %q", hostName)
		}
		rows, err := tx.QueryContext(ctx, `SELECT "table",parent FROM pragma_foreign_key_check`)
		splitCheck(t, err)
		defer rows.Close()
		for rows.Next() {
			var c, p string
			splitCheck(t, rows.Scan(&c, &p))
			broken = append(broken, c+">"+p)
		}
		return nil
	}))
	if len(broken) != 0 {
		t.Fatal(broken)
	}
}
