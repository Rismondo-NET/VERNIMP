package store

import (
	"database/sql"
	"strings"
	"testing"
)

// These rows exercise references and the real resealing path. Only the app
// fixture can prove the CSR, signer, leaf and authenticated audit history.
func manualSplitFixture(t *testing.T, f inactiveFixture, tx *sql.Tx) []splitLoginEvent {
	t.Helper()
	ctx := t.Context()
	c := Certificate{ID: NewID("cert"), Name: "Staging", Names: []string{"leaf.example.test"}, CAProfileID: "manual-csr-staging",
		KeyPolicy: "ecdsa-p256", RenewBeforeDays: 30, Environment: EnvStaging, Created: T(2)}
	v := Version{ID: NewID("ver"), CertificateID: c.ID, OrderID: NewID("csr"), KeySecretID: NewID("sec"),
		LeafPEM: "leaf", ChainPEM: "chain", Fingerprint: strings.Repeat("a", 64),
		Serial: "1", NotBefore: T(0), NotAfter: T(6912000000), Created: T(2)}
	_, err := tx.ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,source,created_ms)
		VALUES(?,'Manual CSR (staging)','','staging','manual',2)`, c.CAProfileID)
	platformOK(t, err)
	platformOK(t, CreateCertificate(ctx, tx, c))
	_, err = tx.ExecContext(ctx, `INSERT INTO secrets VALUES(?,?,'certificate-key',1,randomblob(60),randomblob(64),2)`, v.KeySecretID, v.OrderID)
	platformOK(t, err)
	sealTransferFixture(t, tx, v.KeySecretID, f.transferFixture.source)
	_, err = tx.ExecContext(ctx, `INSERT INTO manual_certificate_profiles(certificate_id,subject)
		VALUES(?,'{"commonName":"","organization":"","organizationalUnit":"","country":"","province":"","locality":""}')`, c.ID)
	platformOK(t, err)
	_, err = tx.ExecContext(ctx, `INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms)
		VALUES(?,?,randomblob(100),?,2)`, v.OrderID, c.ID, v.KeySecretID)
	platformOK(t, err)
	platformOK(t, CreateVersion(ctx, tx, v))
	_, err = tx.ExecContext(ctx, `UPDATE manual_certificate_requests SET version_id=?,chain_trust='environment_trusted' WHERE id=?`, v.ID, v.OrderID)
	platformOK(t, err)
	_, err = tx.ExecContext(ctx, usedSplitSession)
	platformOK(t, err)
	in, out, last := usedSplitEvents()
	event := func(action string, detail map[string]any) splitLoginEvent {
		e := in
		e.kind, e.id, e.action, e.detail = "certificate", c.ID, action, JSONString(detail)
		return e
	}
	return []splitLoginEvent{in,
		event("manual.csr.created", map[string]any{"request": v.OrderID}),
		event("manual.csr.downloaded", map[string]any{"format": "pem", "request": v.OrderID}),
		event("version.manual_uploaded", map[string]any{"chain_trust": ManualTrustEnvironment, "fingerprint": v.Fingerprint,
			"request": v.OrderID, "untrusted_acknowledged": false, "version": v.ID}), out, last}
}

func TestSplitUsedManualPhases(t *testing.T) {
	t.Parallel()
	manualSplitPhases(t, manualSplitFixture)
}

// manualSplitPhases carries one manual history through preview, admission,
// B, Q, F, the compact reader and C. H0, F and C follow the history length.
func manualSplitPhases(t *testing.T, build func(*testing.T, inactiveFixture, *sql.Tx) []splitLoginEvent) {
	ctx := t.Context()
	f := splitBootstrapOnly(t, open(t))
	f.staged = open(t)
	tx := inventoryTx(t, f.db.SQL())
	events := build(t, f, tx)
	h0 := int64(5 + len(events))
	prev := appendUsedSplit(t, tx, events)
	checkUsedSplit(t, tx, nil)
	platformOK(t, tx.Commit())
	reader := splitUsersReader(t, f.db)
	checkUsedSplit(t, reader, nil)
	platformOK(t, CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, h0))
	if CheckSplitFirstLocalHistory(ctx, reader, splitAdminNamed) != ErrConflict ||
		CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, h0-1) != ErrConflict {
		t.Fatal("wrong history boundary accepted")
	}
	platformOK(t, reader.Rollback())
	tx = inventoryTx(t, f.db.SQL())
	f.registerAdmission(t, tx)
	f.appendAdmission(t, tx, prev)
	f.checkAdmission(t, tx, ErrConflict)
	platformOK(t, DeleteUserSessions(ctx, tx, splitAdminNamed))
	f.checkAdmission(t, tx, nil)
	_, err := tx.ExecContext(ctx, `UPDATE split_attempts SET phase='staging_started',revision=3,changed_ms=5`)
	platformOK(t, err)
	f.appendBackupEvents(t, tx)
	platformOK(t, tx.Commit())
	f = stageInactiveFixture(t, f)
	platformOK(t, CheckSplitUsedLocalTeams(ctx, f.source, splitAdminNamed, h0))
	f.check(t, f.platform, DatabaseRole{Role: "platform", Preparing: true}, nil)
	b := DatabaseRole{Role: "combined"}
	f.check(t, f.source, b, nil)
	tx = inventoryTx(t, f.db.SQL())
	drift := map[string]string{
		"trust":   "UPDATE manual_certificate_requests SET chain_trust='untrusted'",
		"owner":   "UPDATE secrets SET object_id='other' WHERE purpose='certificate-key'",
		"key":     "UPDATE versions SET key_secret_id='other'",
		"request": "UPDATE versions SET order_id='other' WHERE rowid=(SELECT min(rowid) FROM versions)",
		"version": "UPDATE manual_certificate_requests SET version_id=NULL WHERE rowid=(SELECT min(rowid) FROM manual_certificate_requests)",
		"source":  "UPDATE ca_profiles SET source='acme'",
		"extra":   "INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('extra','Other','','staging',2)",
	}
	t.Run("B", func(t *testing.T) { f.drift(t, tx, b, drift) })
	f.flip(t, tx)
	t.Run("F", func(t *testing.T) { f.drift(t, tx, f.tenant(), drift) })
	platformOK(t, tx.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	pinned := splitUsersReader(t, f.db)
	f.check(t, pinned, f.tenant(), nil)
	f.checkCompact(t, pinned, nil)
	platformOK(t, pinned.Rollback())
	img := takeSplitImage(t, f, f.db)
	for _, fault := range []string{"valid", "trust", "key", "owner", "extra"} {
		t.Run("C/"+fault, func(t *testing.T) {
			c := completionFor(img.openCell(t))
			tx := c.finish(t)
			c.appendCompletion(t, tx, map[string]any{"seq": h0 + 7, "flip_seq": h0 + 6})
			var want error
			if q := drift[fault]; q != "" {
				_, err := tx.ExecContext(t.Context(), q)
				platformOK(t, err)
				want = ErrConflict
			}
			platformOK(t, tx.Commit())
			checkCompleted(t, splitUsersReader(t, c.db), c.terminal, c.tag, want)
		})
	}
}
