package store

import (
	"database/sql"
	"fmt"
	"testing"
)

// manualInventory writes invented manual certificates the way the monitor
// service does: several certificates, lab/staging and production, renewal,
// cancellation and public downloads, mixed with logins and a team.
type manualInventory struct {
	t       *testing.T
	f       inactiveFixture
	tx      *sql.Tx
	events  []splitLoginEvent
	envs    map[string]bool
	serial  int
	variant string
}

func (m *manualInventory) exec(q string, args ...any) {
	m.t.Helper()
	_, err := m.tx.ExecContext(m.t.Context(), q, args...)
	platformOK(m.t, err)
}

func (m *manualInventory) event(action, cert string, detail any) {
	e := localSplitLogin()
	e.kind, e.id, e.action, e.detail = "certificate", cert, action, JSONString(detail)
	m.events = append(m.events, e)
}

func (m *manualInventory) cert(env, policy, names, subject string) string {
	m.t.Helper()
	id := NewID("cert")
	if !m.envs[env] {
		m.envs[env] = true
		m.exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,source,created_ms)
			VALUES(?,?,'',?,'manual',2)`, "manual-csr-"+env, "Manual CSR ("+env+")", env)
	}
	m.exec(`INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,renew_before_days,environment,created_ms)
		VALUES(?,?,?,?,'null',?,30,?,2)`, id, "Inventory "+id[5:13], names, "manual-csr-"+env, policy, env)
	m.exec(`INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES(?,?)`, id, subject)
	m.request(id)
	return id
}

func (m *manualInventory) request(cert string) string {
	m.t.Helper()
	id, key := NewID("csr"), NewID("sec")
	m.exec(`INSERT INTO secrets VALUES(?,?,'certificate-key',1,randomblob(60),randomblob(64),2)`, key, id)
	sealTransferFixture(m.t, m.tx, key, m.f.transferFixture.source)
	m.exec(`INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms)
		VALUES(?,?,randomblob(100),?,2)`, id, cert, key)
	m.event("manual.csr.created", cert, map[string]any{"request": id})
	return id
}

func (m *manualInventory) download(cert, request string) {
	m.event("manual.csr.downloaded", cert, map[string]any{"format": "pem", "request": request})
}

func (m *manualInventory) upload(cert, request, trust string, ack bool) string {
	m.t.Helper()
	m.serial++
	v := Version{ID: NewID("ver"), CertificateID: cert, OrderID: request, LeafPEM: "leaf", ChainPEM: "chain",
		Fingerprint: fmt.Sprintf("%064x", 0xf00+m.serial), Serial: fmt.Sprintf("%x", 0x100+m.serial),
		NotBefore: T(0), NotAfter: T(6912000000), Created: T(2)}
	platformOK(m.t, m.tx.QueryRowContext(m.t.Context(), `SELECT key_secret_id FROM manual_certificate_requests WHERE id=?`,
		request).Scan(&v.KeySecretID))
	platformOK(m.t, CreateVersion(m.t.Context(), m.tx, v))
	m.exec(`UPDATE manual_certificate_requests SET version_id=?,chain_trust=?,untrusted_acknowledged=? WHERE id=?`, v.ID, trust, ack, request)
	m.exec(`UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=NULL WHERE certificate_id=?`, cert)
	m.event("version.manual_uploaded", cert, map[string]any{"chain_trust": trust, "fingerprint": v.Fingerprint,
		"request": request, "untrusted_acknowledged": ack, "version": v.ID})
	return v.ID
}

func (m *manualInventory) cancel(cert, request string) {
	m.t.Helper()
	var key string
	platformOK(m.t, m.tx.QueryRowContext(m.t.Context(), `DELETE FROM manual_certificate_requests WHERE id=?
		RETURNING key_secret_id`, request).Scan(&key))
	platformOK(m.t, DeleteSecret(m.t.Context(), m.tx, key))
	m.exec(`UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=
		(SELECT id FROM versions WHERE certificate_id=? ORDER BY created_ms DESC,rowid DESC LIMIT 1) WHERE certificate_id=?`, cert, cert)
	m.event("manual.csr.cancelled", cert, map[string]any{"request": request})
}

func (m *manualInventory) publicDownload(cert, version, format string) {
	detail := map[string]any{"approval": "", "download": NewID("download"), "format": format, "legacy": false, "version": version}
	if m.variant == "mcp" {
		detail["authentication"] = "mcp_token"
	}
	m.event("version.downloaded", cert, detail)
}

const manualEmptySubject = `{"commonName":"","organization":"","organizationalUnit":"","country":"","province":"","locality":""}`

func buildManualInventory(variant string) func(*testing.T, inactiveFixture, *sql.Tx) []splitLoginEvent {
	return func(t *testing.T, f inactiveFixture, tx *sql.Tx) []splitLoginEvent {
		t.Helper()
		m := &manualInventory{t: t, f: f, tx: tx, envs: map[string]bool{}, variant: variant}
		in, out, last := usedSplitEvents()
		m.events = append(m.events, in)

		// Staging: two downloads, upload, public download, cancelled renewal,
		// completed renewal.
		a := m.cert("staging", "ecdsa-p256", `["app.example.test"]`, manualEmptySubject)
		var a1 string
		platformOK(t, tx.QueryRowContext(t.Context(), `SELECT id FROM manual_certificate_requests WHERE certificate_id=?`, a).Scan(&a1))
		m.download(a, a1)
		m.download(a, a1)
		trust := ManualTrustEnvironment
		if variant == "staging-system" {
			trust = ManualTrustSystem
		}
		va1 := m.upload(a, a1, trust, variant == "staging-ack")
		m.publicDownload(a, va1, "fullchain")
		a2 := m.request(a)
		switch variant {
		case "renew-pending":
			// The pending index forbids a second row; only the event can differ.
			m.event("manual.csr.created", a, map[string]any{"request": NewID("csr")})
		case "private-download":
			m.event("version.downloaded", a, map[string]any{"approval": "", "download": NewID("download"),
				"format": "key", "legacy": false, "version": va1})
		}
		m.cancel(a, a2)
		switch variant {
		case "download-cancelled":
			m.download(a, a2)
		case "upload-cancelled":
			m.event("version.manual_uploaded", a, map[string]any{"chain_trust": ManualTrustEnvironment,
				"fingerprint": fmt.Sprintf("%064x", 0xabc), "request": a2, "untrusted_acknowledged": false, "version": NewID("ver")})
		}
		a3 := m.request(a)
		m.download(a, a3)
		m.upload(a, a3, ManualTrustEnvironment, false)
		m.events = append(m.events, out, in)
		m.events = append(m.events, usedSplitTeam(t, tx, "Ops"))

		// Production: an acknowledged private chain with a full subject and
		// mixed names, and a system-trusted certificate with a cancelled renewal.
		b := m.cert("production", "rsa-3072", `["www.example.test","*.example.test","192.0.2.3"]`,
			`{"commonName":"www.example.test","organization":"Example","organizationalUnit":"","country":"AT","province":"","locality":"Wien"}`)
		var b1 string
		platformOK(t, tx.QueryRowContext(t.Context(), `SELECT id FROM manual_certificate_requests WHERE certificate_id=?`, b).Scan(&b1))
		trust = ManualTrustUntrusted
		if variant == "production-environment" {
			trust = ManualTrustEnvironment
		}
		m.upload(b, b1, trust, variant != "production-environment")
		c := m.cert("production", "ecdsa-p256", `["api.example.test"]`, manualEmptySubject)
		var c1 string
		platformOK(t, tx.QueryRowContext(t.Context(), `SELECT id FROM manual_certificate_requests WHERE certificate_id=?`, c).Scan(&c1))
		m.download(c, c1)
		m.upload(c, c1, ManualTrustSystem, false)
		c2 := m.request(c)
		if variant != "pending" {
			m.cancel(c, c2)
		}
		if variant == "cancel-cleared" {
			m.exec(`UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=NULL WHERE certificate_id=?`, c)
		}
		if variant == "other-actor" {
			m.events[len(m.events)-1].actor = NewID("usr")
		}
		platformOK(t, func() error { _, err := tx.ExecContext(t.Context(), usedSplitSession); return err }())
		return append(m.events, out, last)
	}
}

func TestSplitUsedManualInventoryPhases(t *testing.T) {
	t.Parallel()
	manualSplitPhases(t, buildManualInventory(""))
}

func TestSplitUsedManualInventoryCounts(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	tx := inventoryTx(t, f.db.SQL())
	events := buildManualInventory("")(t, f, tx)
	appendUsedSplit(t, tx, events)
	checkUsedSplit(t, tx, nil)
	p, ok := splitLoginHistory(t.Context(), tx, splitAdminNamed, 5+len(events), false)
	if !ok || p.teams != 1 || p.manualProfiles != 2 || p.manualCertificates != 3 || p.manualVersions != 4 {
		t.Fatalf("profile %+v, %v", p, ok)
	}
	var cancelled int
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT count(*) FROM manual_certificate_profiles
		WHERE renewal_csr_cancelled_for IS NOT NULL`).Scan(&cancelled))
	if cancelled != 1 {
		t.Fatalf("%d cancelled renewals", cancelled)
	}
}

func TestSplitUsedManualInventoryRefusals(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	for _, variant := range []string{"pending", "renew-pending", "private-download", "mcp", "download-cancelled",
		"upload-cancelled", "cancel-cleared", "staging-system", "staging-ack", "production-environment", "other-actor"} {
		t.Run(variant, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			events := buildManualInventory(variant)(t, f, tx)
			appendUsedSplit(t, tx, events)
			checkUsedSplit(t, tx, ErrConflict)
			if CheckSplitUsedLocalTeams(t.Context(), tx, splitAdminNamed, int64(5+len(events))) != ErrConflict {
				t.Fatal("recheck accepted the refused history")
			}
		})
	}
}
