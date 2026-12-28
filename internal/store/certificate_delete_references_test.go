package store

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"testing"
)

// secretColumn is a column of the migrated schema that can name a secret.
type secretColumn struct{ table, column string }

// secretColumns lists every column of the migrated schema that has a foreign
// key to secrets, or whose name says it holds a secret's ID.
func secretColumns(t *testing.T) []secretColumn {
	t.Helper()
	ctx := t.Context()
	db := open(t)
	rows, err := db.SQL().QueryContext(ctx, `SELECT m.name, c.name,
			EXISTS(SELECT 1 FROM pragma_foreign_key_list(m.name) f WHERE f."from"=c.name COLLATE NOCASE AND f."table"='secrets' COLLATE NOCASE)
		FROM sqlite_schema m JOIN pragma_table_xinfo(m.name) c
		WHERE m.type='table' AND m.name NOT GLOB 'sqlite_*' ORDER BY m.name, c.cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	named := regexp.MustCompile(`(?i)(^|_)secret_id$`)
	var out []secretColumn
	for rows.Next() {
		var c secretColumn
		var references bool
		if err := rows.Scan(&c.table, &c.column, &references); err != nil {
			t.Fatal(err)
		}
		if references || named.MatchString(c.column) {
			out = append(out, c)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("no column naming a secret found; the query is broken")
	}
	return out
}

// certificateKeyColumns are the columns that can hold a certificate's private
// key (purpose certificate-key). ReleaseKey, ReleaseCertificateKeys and
// CertificateKeys must each handle all of them.
var certificateKeyColumns = map[secretColumn]bool{
	{"versions", "key_secret_id"}:                    true,
	{"acme_orders", "key_secret_id"}:                 true,
	{"adcs_requests", "key_secret_id"}:               true,
	{"manual_certificate_requests", "key_secret_id"}: true,
}

// otherSecretColumns hold secrets of other purposes, never a certificate key.
// Each says what it holds and where that is written.
var otherSecretColumns = map[secretColumn]string{
	{"acmes_eab", "secret_id"}:                         "EAB key of the ACME server (acme-server-eab, internal/acmeserver)",
	{"scep_credentials", "secret_id"}:                  "registration authority key, static challenge or Intune key of a SCEP profile (scep-ra-key, scep-challenge, scep-intune-key, internal/scep)",
	{"ca_profiles", "account_key_secret_id"}:           "ACME account key (acme-account-key, internal/acme)",
	{"ca_profiles", "eab_hmac_secret_id"}:              "EAB HMAC key of a CA profile (acme-eab-hmac-key, internal/lifecycle/objects.go)",
	{"connection_profiles", "auth_secret_id"}:          "device credential or assertion key of a connection (device-token or the adapter's credential kind, internal/lifecycle)",
	{"console_certificate", "key_secret_id"}:           "key of the console's own TLS certificate (console-key, internal/app/console.go)",
	{"discovery_sources", "ct_token_secret_id"}:        "Cert Spotter API token (discovery-cert-spotter-token, internal/discovery)",
	{"discovery_ssh_hosts", "key_secret_id"}:           "Per-host SSH login seed (discovery-ssh-key, internal/discovery)",
	{"dns_profiles", "credential_secret_id"}:           "DNS provider credential (dns-credential, internal/lifecycle/objects.go)",
	{"heartbeat_settings", "url_secret_id"}:            "heartbeat URL (heartbeat-url, internal/heartbeat)",
	{"internal_ca", "key_secret_id"}:                   "key of the internal worker and console CA (internal-ca-key, internal/internalca)",
	{"issuing_ca_crl_failures", "key_secret_id"}:       "signing key of an issuing CA generation (issuing-ca-key, internal/issuingca/root.go)",
	{"issuing_ca_crl_restore_margin", "key_secret_id"}: "signing key of an issuing CA generation (issuing-ca-key)",
	{"issuing_ca_generations", "key_secret_id"}:        "signing key of an issuing CA generation (issuing-ca-key)",
	{"issuing_ca_requests", "key_secret_id"}:           "key of a subordinate CA request (issuing-ca-key)",
	{"issuing_ca_root_drafts", "key_secret_id"}:        "key of a root CA draft (issuing-ca-key)",
	{"issuing_ca_versions", "key_secret_id"}:           "the generation's signing key that issued the version, not the leaf key (RecordIssuingCAVersion copies g.KeySecretID)",
	{"ldap_sign_in", "bind_secret_id"}:                 "LDAP bind credential (ldap-bind, internal/authn)",
	{"tenant_ldap_sign_in", "bind_secret_id"}:          "LDAP bind credential of one tenant (ldap-bind, internal/authn)",
	{"notification_secrets", "secret_id"}:              "notification channel secret (notification_<field>, internal/notify)",
	{"pending_connection_certificates", "secret_id"}:   "assertion key of a connection being replaced (the adapter's credential kind, internal/lifecycle/connection_certificate.go)",
	{"secret_stores", "credential_secret_id"}:          "secret ID that signs in to a secret store (secret-store-sign-in, internal/lifecycle/secret_stores.go)",
	{"secret_store_credentials", "secret_id"}:          "the typed part of a DNS or device credential that is read from a secret store (internal/lifecycle/secret_stores.go)",
	{"platform_updates", "token_id"}:                   "release source token (platform-update-token, internal/updates)",
	{"sign_in_settings", "pending_secret_id"}:          "sign-in certificate key (sign_in_certificate, internal/authn/federation.go)",
	{"sign_in_settings", "secret_id"}:                  "sign-in certificate key (sign_in_certificate)",
	{"sign_in_settings", "tested_secret_id"}:           "sign-in certificate key (sign_in_certificate)",
	{"worker_operations", "password_secret_id"}:        "PFX password of a worker delivery (worker-pfx-password, internal/workerchan)",
}

// Every column that can name a secret is either a certificate key column,
// handled by the deletion, or excluded with the reason it never holds one. A
// new column fails here until someone decides which it is.
func TestEveryColumnNamingASecretIsClassified(t *testing.T) {
	found := map[secretColumn]bool{}
	var unclassified []string
	for _, c := range secretColumns(t) {
		found[c] = true
		if !certificateKeyColumns[c] && otherSecretColumns[c] == "" {
			unclassified = append(unclassified, c.table+"."+c.column)
		}
	}
	sort.Strings(unclassified)
	for _, c := range unclassified {
		t.Errorf("%s can name a secret, but is neither released with a certificate key nor excluded with a reason", c)
	}
	for c := range certificateKeyColumns {
		if !found[c] {
			t.Errorf("%s.%s is listed as a certificate key column but does not exist", c.table, c.column)
		}
	}
	for c := range otherSecretColumns {
		if !found[c] {
			t.Errorf("%s.%s is excluded but does not exist", c.table, c.column)
		}
	}
}

// certificateKeyFixtures puts one row that references key into each
// certificate key column, for the certificate "cert" and its job "job".
var certificateKeyFixtures = map[secretColumn]string{
	{"versions", "key_secret_id"}: `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		VALUES('ver','cert','ord','','',?,'fp-invented',0,0,'01',0)`,
	{"acme_orders", "key_secret_id"}: `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('ord','cert','job','ca','valid',?,0,0)`,
	{"adcs_requests", "key_secret_id"}: `INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms)
		VALUES('job','ca',?,X'01','issued',0,0)`,
	{"manual_certificate_requests", "key_secret_id"}: `INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms)
		VALUES('req','cert',X'01',?,0)`,
}

// Each function that finds or releases the keys of a certificate covers every
// certificate key column, shown with real rows: CertificateKeys lists the key
// of each, and after ReleaseCertificateKeys, or ReleaseKey for each key, no
// certificate key column names one of them.
func TestCertificateKeyFunctionsCoverEveryColumn(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	conn := db.SQL()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('ca','ca','','lab',0,'adcs-agent')`)
	exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('worker','worker.test','worker.test','lab','invented','active',0,X'01')`)
	exec(`INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days) VALUES('ca','worker','lab','test','[]','[]',1)`)
	exec(`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,archived,paused) VALUES('cert','invented','[]','ca','{}','lab',0,1,1)`)
	exec(`INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES('cert','{}')`)
	exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job','issue','job','certificate','cert','succeeded',0,0,0)`)
	keys := map[secretColumn]string{}
	var want []string
	for c := range certificateKeyColumns {
		insert := certificateKeyFixtures[c]
		if insert == "" {
			t.Fatalf("%s.%s has no fixture row in this test", c.table, c.column)
		}
		key := fmt.Sprintf("sec_%024x", len(want)+1)
		exec(`INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES(?,'invented','certificate-key',1,X'00',X'00',0)`, key)
		exec(insert, key)
		keys[c] = key
		want = append(want, key)
	}
	sort.Strings(want)

	listed, err := CertificateKeys(ctx, conn, "cert")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, k := range listed {
		if !slices.Contains(got, k.SecretID) {
			got = append(got, k.SecretID)
		}
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Fatalf("CertificateKeys: got %v, want keys from %v", got, keys)
	}

	// Each case starts with all references in place. A single-key replay
	// must also leave all other keys of this same certificate alone.
	checkRelease := func(only string) {
		t.Helper()
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if only == "" {
			err = ReleaseCertificateKeys(ctx, tx, "cert")
		} else {
			err = ReleaseKey(ctx, tx, only)
		}
		if err != nil {
			t.Fatal(err)
		}
		for c, key := range keys {
			var present bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+c.table+` WHERE `+c.column+`=?)`, key).Scan(&present); err != nil {
				t.Fatal(err)
			}
			if present != (only != "" && key != only) {
				t.Errorf("release %q (empty means whole certificate): %s.%s reference present = %v", only, c.table, c.column, present)
			}
			if only == "" || key == only {
				if err := DeleteSecret(ctx, tx, key); err != nil {
					t.Fatalf("delete after releasing %s.%s: %v", c.table, c.column, err)
				}
			}
		}
	}
	checkRelease("")
	for _, key := range want {
		checkRelease(key)
	}
}
