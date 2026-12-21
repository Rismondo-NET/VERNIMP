package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func openLab(t *testing.T) (splitLab, OpenUpdateSetOptions) {
	t.Helper()
	l, create := updateLab(t)
	blue := l.tenants["blue"]
	key, _ := fixtureKey(t, blue)
	destroy(t, blue, &keystore.Keystore{Vault: blue.vault, Clock: blue.clk}, key)
	row, err := store.GetTenant(l.ctx, l.db.SQL(), "blue")
	must(t, err)
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(l.ctx, tx, row.ID, 1, 3, row.SchemaVersion)
	}))
	cell := create.Cells[row.ID]
	cell.Generation = 3
	create.Cells[row.ID] = cell
	set, err := CreateUpdateSet(l.ctx, create)
	must(t, err)
	return l, OpenUpdateSetOptions{RequestID: create.RequestID, InstanceID: l.id, ServerVersion: create.ServerVersion,
		From: l.out, Installation: l.vault, Expected: set, Clock: l.clk}
}

func refuseOpen(t *testing.T, opt OpenUpdateSetOptions) {
	t.Helper()
	err := OpenUpdateSet(t.Context(), opt)
	if err == nil {
		t.Fatal("unusable archived set accepted")
	}
	if strings.Contains(err.Error(), opt.From) || strings.Contains(err.Error(), opt.RequestID) || strings.Contains(err.Error(), opt.InstanceID) {
		t.Fatal("update details exposed")
	}
}

func setFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	must(t, filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			files[path] = "dir"
			return nil
		}
		files[path], err = fileDigest(t.Context(), path)
		return err
	}))
	return files
}

func TestOpenUpdateSetWithoutSources(t *testing.T) {
	// No parallel test: confine the process temp directory for cleanup checks.
	l, opt := openLab(t)
	for _, f := range []fixture{l.fixture, l.tenants["amber"], l.tenants["blue"]} {
		must(t, f.db.Close())
		for _, path := range []string{f.dbPath, f.keyPath, f.dbPath + ".audit-anchor"} {
			must(t, os.Rename(path, path+".away"))
		}
	}
	ledger := l.tenants["blue"].dbPath + erasure.Suffix
	must(t, os.Rename(ledger, ledger+".away"))
	opt.From = filepath.Join(t.TempDir(), "offline-copy")
	must(t, os.Rename(l.out, opt.From))
	before := setFiles(t, opt.From)
	work := t.TempDir()
	t.Setenv("TMPDIR", work)
	t.Setenv("TMP", work)
	t.Setenv("TEMP", work)
	must(t, OpenUpdateSet(l.ctx, opt))
	for _, m := range opt.Expected.Members {
		if m.Target == "blue" {
			if m.Generation != 3 {
				t.Fatal("missing suspended generation")
			}
			path := filepath.Join(opt.From, m.Directory, m.Record.Name)
			must(t, os.Rename(path, path+".away"))
			refuseOpen(t, opt)
			must(t, os.Rename(path+".away", path))
		}
	}
	must(t, OpenUpdateSet(l.ctx, opt))
	if !reflect.DeepEqual(before, setFiles(t, opt.From)) {
		t.Fatal("archive tree changed during verification")
	}
	entries, err := os.ReadDir(work)
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("staged verification files left behind")
	}
}

func TestOpenUpdateSetRefusesWrongEvidence(t *testing.T) {
	limitBackup(t)
	l, opt := openLab(t)
	var blue, platform int
	for i, m := range opt.Expected.Members {
		switch m.Target {
		case "blue":
			blue = i
		case platformTarget:
			platform = i
		}
	}
	for name, change := range map[string]func(*OpenUpdateSetOptions){
		"request":             func(o *OpenUpdateSetOptions) { o.RequestID = store.NewID("update") },
		"version":             func(o *OpenUpdateSetOptions) { o.ServerVersion = "0.1.38" },
		"instance":            func(o *OpenUpdateSetOptions) { o.InstanceID = store.NewID("inst") },
		"wrong key":           func(o *OpenUpdateSetOptions) { o.Installation = l.tenants["amber"].vault },
		"missing key":         func(o *OpenUpdateSetOptions) { o.Installation = nil },
		"manifest digest":     func(o *OpenUpdateSetOptions) { o.Expected.ManifestSHA256 = digest(nil) },
		"generation":          func(o *OpenUpdateSetOptions) { o.Expected.Members[blue].Generation-- },
		"platform generation": func(o *OpenUpdateSetOptions) { o.Expected.Members[platform].Generation++ },
		"directory":           func(o *OpenUpdateSetOptions) { o.Expected.Members[blue].Directory = ".." },
		"name":                func(o *OpenUpdateSetOptions) { o.Expected.Members[platform].Record.Name = "../other" },
		"head":                func(o *OpenUpdateSetOptions) { o.Expected.Members[blue].Record.ChainHead.Hash = digest(nil) },
		"size":                func(o *OpenUpdateSetOptions) { o.Expected.Members[platform].Record.SizeBytes++ },
		"duplicate":           func(o *OpenUpdateSetOptions) { o.Expected.Members[blue] = o.Expected.Members[platform] },
		"missing": func(o *OpenUpdateSetOptions) {
			o.Expected.Members = append(o.Expected.Members[:blue], o.Expected.Members[blue+1:]...)
		},
		"authentication": func(o *OpenUpdateSetOptions) { o.Expected.Members[blue].Record.Authenticated = false },
		"timestamp": func(o *OpenUpdateSetOptions) {
			o.Expected.Members[platform].Record.CreatedAt = l.clk.Now().Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			bad.Expected.Members = append([]UpdateSetMember(nil), opt.Expected.Members...)
			change(&bad)
			refuseOpen(t, bad)
		})
	}
	ctx, cancel := context.WithCancel(l.ctx)
	cancel()
	if !errors.Is(OpenUpdateSet(ctx, opt), context.Canceled) {
		t.Fatal("cancellation not preserved")
	}
	must(t, OpenUpdateSet(l.ctx, opt))
}

func TestOpenUpdateSetDamagedFiles(t *testing.T) {
	limitBackup(t)
	l, opt := openLab(t)
	before := setFiles(t, opt.From)
	manifest := filepath.Join(l.out, opt.Expected.ID+".vset")
	paths := []string{manifest}
	for _, m := range opt.Expected.Members {
		paths = append(paths, filepath.Join(l.out, m.Directory, m.Record.Name))
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		must(t, err)
		must(t, os.Rename(path, path+".held"))
		refuseOpen(t, opt)
		raw[len(raw)-1] ^= 1
		must(t, os.WriteFile(path, raw, 0600))
		bad := opt
		if path == manifest {
			// A matching outer checksum must not bypass the manifest MAC.
			bad.Expected.ManifestSHA256 = digest(raw)
		}
		refuseOpen(t, bad)
		must(t, os.Remove(path))
		must(t, os.Rename(path+".held", path))
	}
	if !reflect.DeepEqual(before, setFiles(t, opt.From)) {
		t.Fatal("verification changed archived files")
	}
	must(t, OpenUpdateSet(l.ctx, opt))
}

func TestOpenUpdateSetSignedRosterMismatch(t *testing.T) {
	limitBackup(t)
	l, opt := openLab(t)
	path := filepath.Join(opt.From, opt.Expected.ID+".vset")
	raw, err := os.ReadFile(path)
	must(t, err)
	var manifest setManifest
	must(t, json.Unmarshal(raw[:len(raw)-sha256.Size], &manifest))
	for i, m := range manifest.Members {
		if m.Target == "blue" {
			manifest.Members = append(manifest.Members[:i], manifest.Members[i+1:]...)
			opt.Expected.Members = append(opt.Expected.Members[:i], opt.Expected.Members[i+1:]...)
			break
		}
	}
	// Both outer proofs now agree, but the archived register still requires blue.
	raw, err = manifest.encode(l.vault)
	must(t, err)
	opt.Expected.ManifestSHA256 = digest(raw)
	must(t, os.WriteFile(path, raw, 0600))
	refuseOpen(t, opt)
}

// Re-sign only generated test data. A valid archive MAC and matching outer
// proofs do not replace the internal role, roster, journal and ledger checks.
func TestOpenUpdateSetAuthenticatedPlatform(t *testing.T) {
	limitBackup(t)
	l, original := openLab(t)
	path := filepath.Join(original.From, original.Expected.ID+".vset")
	raw, err := os.ReadFile(path)
	must(t, err)
	var index int
	for i, m := range original.Expected.Members {
		if m.Target == platformTarget {
			index = i
		}
	}
	p := original.Expected.Members[index]
	archive := filepath.Join(original.From, p.Directory, p.Record.Name)
	base, err := os.ReadFile(archive)
	must(t, err)
	for name, query := range map[string]string{
		"control":        "",
		"preparing":      `UPDATE database_role SET preparing=1`,
		"changed state":  `UPDATE tenants SET state='active' WHERE id='blue'`,
		"altered key":    `UPDATE tenant_keys SET ciphertext=zeroblob(length(ciphertext)) WHERE tenant_id='blue'`,
		"self resolved":  `UPDATE backup_set_members SET state='failed',finished_ms=(SELECT created_ms FROM backup_sets) WHERE target='platform'`,
		"missing intent": `UPDATE journal SET idempotency_key='other' WHERE step='publish' AND idempotency_key='blue'`,
		"broken ledger":  "",
	} {
		t.Run(name, func(t *testing.T) {
			opt := original
			opt.Expected.Members = append([]UpdateSetMember(nil), original.Expected.Members...)
			must(t, os.WriteFile(archive, base, 0600))
			snapshot := filepath.Join(t.TempDir(), databaseName)
			m, files, err := verify(l.ctx, l.clk, archive, snapshot, l.vault, false)
			must(t, err)
			if query != "" {
				db, err := store.OpenExisting(l.ctx, snapshot)
				must(t, err)
				result, err := db.SQL().Exec(query)
				must(t, errors.Join(err, db.Close()))
				n, err := result.RowsAffected()
				must(t, err)
				if n != 1 {
					t.Fatal("test did not change exactly one row")
				}
			}
			if name == "broken ledger" {
				files.ledger = []byte("not a ledger")
				m.SHA256[erasureName] = digest(files.ledger)
			}
			m.SHA256[databaseName], err = fileDigest(l.ctx, snapshot)
			must(t, err)
			var updated bytes.Buffer
			must(t, writeArchive(l.ctx, &updated, m, snapshot, files, l.vault))
			must(t, os.WriteFile(archive, updated.Bytes(), 0600))
			_, _, err = verify(l.ctx, l.clk, archive, filepath.Join(t.TempDir(), databaseName), l.vault, false)
			must(t, err)
			var manifest setManifest
			must(t, json.Unmarshal(raw[:len(raw)-sha256.Size], &manifest))
			manifest.Members[index].SHA256 = digest(updated.Bytes())
			opt.Expected.Members[index].SHA256 = manifest.Members[index].SHA256
			opt.Expected.Members[index].Record.SizeBytes = int64(updated.Len())
			signed, err := manifest.encode(l.vault)
			must(t, err)
			opt.Expected.ManifestSHA256 = digest(signed)
			must(t, os.WriteFile(path, signed, 0600))
			if name == "control" {
				must(t, OpenUpdateSet(l.ctx, opt))
			} else {
				refuseOpen(t, opt)
			}
		})
	}
}
