package backup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// This test also runs unchanged on the integration base. Construct the expected
// bytes independently of Create, using the original format-3 encoder and the
// same frozen source. The random filename is not part of the archive.
func TestCombinedBackupContract(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, prior, _ := f.make(t, 0)
	f.clk.Advance(time.Hour)
	key, _ := fixtureKey(t, f)
	destroy(t, f, &keystore.Keystore{Vault: f.vault, Clock: f.clk}, key)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	_, err := f.db.SQL().Exec(`VACUUM INTO ?`, snapshot)
	must(t, err)
	dbHash, err := fileDigest(f.ctx, snapshot)
	must(t, err)
	anchor, err := os.ReadFile(f.dbPath + ".audit-anchor")
	must(t, err)
	ledger, err := os.ReadFile(f.dbPath + erasure.Suffix)
	must(t, err)
	head, err := f.aud.Head(f.ctx)
	must(t, err)
	schema, err := store.SchemaVersion(f.ctx, f.db.SQL())
	must(t, err)
	m := Manifest{FormatVersion: 3, InstanceID: f.id, SchemaVersion: schema, ServerVersion: "test", CreatedAt: f.clk.Now(), ChainHead: head, SHA256: map[string]string{"database.sqlite": dbHash, "audit-anchor": digest(anchor), "erasures": digest(ledger)}}
	var expected bytes.Buffer
	must(t, writeArchive(f.ctx, &expected, m, snapshot, &sidecars{anchor: anchor, ledger: ledger}, f.vault))
	rec, path, steps := f.make(t, 1)
	raw, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(raw, expected.Bytes()) || ArchiveBasename(rec.Name, f.id) == "" || rec != (Record{CreatedAt: m.CreatedAt, Name: rec.Name, SizeBytes: int64(expected.Len()), ChainHead: head, Authenticated: true}) {
		t.Fatal("single archive bytes, name or record changed")
	}
	files, err := os.ReadDir(f.out)
	must(t, err)
	if len(files) != 1 || files[0].Name() != rec.Name || path == prior {
		t.Fatal("combined layout or pruning changed")
	}
	var actor, action, kind, object, outcome, detail string
	must(t, f.db.SQL().QueryRow(`SELECT actor,action,object_type,object_id,outcome,detail FROM audit_log WHERE seq=?`, head.Seq+1).Scan(&actor, &action, &kind, &object, &outcome, &detail))
	wantDetail, err := json.Marshal(map[string]any{
		"name": rec.Name, "size_bytes": expected.Len(), "created_at": m.CreatedAt,
		"head_seq": head.Seq, "head_hash": head.Hash, "head_rows": head.Rows, "authenticated": true,
	})
	must(t, err)
	if actor != "cli" || action != "backup.created" || kind != "instance" || object != f.id || outcome != "ok" || detail != string(wantDetail) {
		t.Fatal("combined backup audit event changed")
	}
	status, err := ReadStatus(f.ctx, f.db.SQL(), f.clk)
	must(t, err)
	zero := int64(0)
	if !reflect.DeepEqual(status, Status{LastBackup: &rec, AgeSeconds: &zero}) {
		t.Fatal("combined status changed")
	}
	want := []string{"SQLite snapshot taken.", "Authenticated archive written; it does not contain the key-encryption key.", "Archive authentication, checksums, snapshot and audit chain verified.", "Verified archive published: " + rec.Name, "Backup recorded in the live audit log.", "Retention removed 1 older archive(s)."}
	if !reflect.DeepEqual(steps, want) {
		t.Fatal("combined progress changed")
	}
	sets, err := store.ListBackupSets(f.ctx, f.db.SQL())
	must(t, err)
	if len(sets) != 0 {
		t.Fatal("combined mode wrote set metadata")
	}
}
