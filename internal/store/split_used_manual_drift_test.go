package store

import (
	"strings"
	"testing"
)

func TestSplitUsedManualEvents(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	for name, change := range map[string]func([]splitLoginEvent){
		"first-login":      func(e []splitLoginEvent) { e[0].detail = "{}" },
		"actor":            func(e []splitLoginEvent) { e[1].actor = NewID("usr") },
		"type":             func(e []splitLoginEvent) { e[2].kind = "user" },
		"object":           func(e []splitLoginEvent) { e[3].id = NewID("cert") },
		"missing-download": func(e []splitLoginEvent) { e[2] = e[1] },
		"order":            func(e []splitLoginEvent) { e[1], e[2] = e[2], e[1] },
		"request":          func(e []splitLoginEvent) { e[1].detail = JSONString(map[string]string{"request": NewID("csr")}) },
		"format":           func(e []splitLoginEvent) { e[2].detail = strings.Replace(e[2].detail.(string), "pem", "der", 1) },
		"extra": func(e []splitLoginEvent) {
			e[3].detail = strings.Replace(e[3].detail.(string), "}", `,"extra":false}`, 1)
		},
		"outcome":        func(e []splitLoginEvent) { e[3].outcome = "failed" },
		"ack":            func(e []splitLoginEvent) { e[3].detail = strings.Replace(e[3].detail.(string), "false", "true", 1) },
		"version":        func(e []splitLoginEvent) { e[3].detail = strings.Replace(e[3].detail.(string), "ver_", "bad_", 1) },
		"logout":         func(e []splitLoginEvent) { e[4].detail = e[0].detail },
		"missing-logout": func(e []splitLoginEvent) { e[4] = e[0] },
		"last-login":     func(e []splitLoginEvent) { e[5].detail = "{}" },
		"time":           func(e []splitLoginEvent) { e[2].ts = 3 },
		"link":           func(e []splitLoginEvent) { e[4].prev = "other" },
		"duplicate-hash": func(e []splitLoginEvent) { e[1].hash = strings.Repeat("b", 64); e[4].hash = e[1].hash },
	} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			ev := manualSplitFixture(t, f, tx)
			change(ev)
			appendUsedSplit(t, tx, ev)
			checkUsedSplit(t, tx, ErrConflict)
			if CheckSplitUsedLocalTeams(t.Context(), tx, splitAdminNamed, 11) != ErrConflict {
				t.Fatal("recheck accepted altered history")
			}
		})
	}
}

func TestSplitUsedManualRows(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	tx := inventoryTx(t, f.db.SQL())
	appendUsedSplit(t, tx, manualSplitFixture(t, f, tx))
	for name, q := range map[string]string{
		"ca-account":    "UPDATE ca_profiles SET account_url='other'",
		"ca-roots":      "UPDATE ca_profiles SET issuer_roots_pem='other'",
		"ca-time":       "UPDATE ca_profiles SET created_ms=1",
		"name":          "UPDATE certificates SET name=' '",
		"uppercase":     `UPDATE certificates SET names='["UP.example.test"]'`,
		"paused":        "UPDATE certificates SET paused=1",
		"dns":           "UPDATE certificates SET dns_profile_ids='[]'",
		"subject":       "UPDATE manual_certificate_profiles SET subject='{}'",
		"request-time":  "UPDATE manual_certificate_requests SET created_ms=3",
		"key-time":      "UPDATE secrets SET created_ms=3 WHERE purpose='certificate-key'",
		"key-version":   "UPDATE secrets SET key_version=2 WHERE purpose='certificate-key'",
		"extra-key":     "INSERT INTO secrets VALUES('other','other','certificate-key',1,randomblob(60),randomblob(64),2)",
		"key-alias":     "UPDATE secrets SET object_id=(SELECT id FROM manual_certificate_requests) WHERE purpose='console-key'",
		"serial":        "UPDATE versions SET serial='01'",
		"future":        "UPDATE versions SET not_before_ms=1000",
		"fractional":    "UPDATE versions SET not_before_ms=1",
		"receipt":       "UPDATE versions SET received_ms=3",
		"leaf":          "UPDATE versions SET leaf_pem=''",
		"chain":         "UPDATE versions SET chain_pem=''",
		"fingerprint":   "UPDATE versions SET fingerprint=lower(hex(randomblob(32)))",
		"clock":         "UPDATE versions SET clock_disagreement_ms=1",
		"early":         "UPDATE versions SET early_replacement=1",
		"shadow":        "CREATE TEMP TABLE versions AS SELECT * FROM main.versions",
		"bare-wildcard": `UPDATE certificates SET names='["*.test"]'`,
		"duplicate":     `UPDATE certificates SET names='["leaf.example.test","leaf.example.test"]'`,
		"zone":          `UPDATE certificates SET names='["fe80::1%eth0"]'`,
		"mapped":        `UPDATE certificates SET names='["::ffff:192.0.2.3"]'`,
		"renew-range":   "UPDATE certificates SET renew_before_days=366",
		"policy":        "UPDATE certificates SET key_policy='rsa-4096'",
		"environment":   "UPDATE certificates SET environment='production'",
		"cn":            `UPDATE manual_certificate_profiles SET subject='{"commonName":"other.example.test","organization":"","organizationalUnit":"","country":"","province":"","locality":""}'`,
		"country":       `UPDATE manual_certificate_profiles SET subject='{"commonName":"","organization":"","organizationalUnit":"","country":"at","province":"","locality":""}'`,
		"cancelled-for": "UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=(SELECT id FROM versions)",
		"expired":       "UPDATE versions SET not_after_ms=created_ms",
		"system-trust":  "UPDATE manual_certificate_requests SET chain_trust='system_trusted'",
		"acknowledged":  "UPDATE manual_certificate_requests SET untrusted_acknowledged=1",
		"pending": `INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms)
			SELECT 'csr_000000000000000000000000',certificate_id,csr_der,key_secret_id,created_ms FROM manual_certificate_requests`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			checkUsedSplit(t, tx, nil)
			_, err := tx.ExecContext(ctx, "SAVEPOINT drift")
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, q)
			platformOK(t, err)
			checkUsedSplit(t, tx, ErrConflict)
			if CheckSplitUsedLocalTeams(ctx, tx, splitAdminNamed, 11) != ErrConflict {
				t.Fatal("recheck accepted altered inventory")
			}
			_, err = tx.ExecContext(ctx, "ROLLBACK TO drift; RELEASE drift")
			platformOK(t, err)
		})
	}
	checkUsedSplit(t, tx, nil)
	// The product accepts these values; the earlier staging-only profile did not.
	for name, q := range map[string]string{
		"two-names":   `UPDATE certificates SET names='["one.example.test","two.example.test"]'`,
		"wildcard":    `UPDATE certificates SET names='["*.example.test"]'`,
		"address":     `UPDATE certificates SET names='["192.0.2.3","2001:db8::1"]'`,
		"renew":       "UPDATE certificates SET renew_before_days=31",
		"renewal-due": "UPDATE versions SET not_after_ms=2592000000",
		"subject":     `UPDATE manual_certificate_profiles SET subject='{"commonName":"leaf.example.test","organization":"Example","organizationalUnit":"","country":"AT","province":"","locality":"Wien"}'`,
		"rsa":         "UPDATE certificates SET key_policy='rsa-3072'",
	} {
		t.Run("accept/"+name, func(t *testing.T) {
			ctx := t.Context()
			_, err := tx.ExecContext(ctx, "SAVEPOINT widen")
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, q)
			platformOK(t, err)
			checkUsedSplit(t, tx, nil)
			platformOK(t, CheckSplitUsedLocalTeams(ctx, tx, splitAdminNamed, 11))
			_, err = tx.ExecContext(ctx, "ROLLBACK TO widen; RELEASE widen")
			platformOK(t, err)
		})
	}
}
