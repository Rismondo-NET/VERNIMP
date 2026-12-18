package updater

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// tree lists every entry below dir, relative and with "/" after a directory.
// The random suffix of a staging directory is replaced by "*".
func tree(t *testing.T, dir string) []string {
	t.Helper()
	random := regexp.MustCompile(`restored-[^/]+`)
	var out []string
	must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = random.ReplaceAllString(filepath.ToSlash(rel), "restored-*")
		if d.IsDir() {
			rel += "/"
		}
		out = append(out, rel)
		return nil
	}))
	slices.Sort(out)
	return out
}

func sameTree(t *testing.T, step string, got []string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s: transaction directory\n got  %q\n want %q", step, got, want)
	}
}

// TestCombinedHelperFilesArePinned fixes what the helper leaves in the
// transaction directory of a combined installation (one database): names,
// layout, the receipt's fields and the classes it reports. It was written and
// run before the helper learned about sets, and must pass unchanged after.
func TestCombinedHelperFilesArePinned(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newLab(t)
	must(t, os.Remove(l.archive))
	must(t, l.db.Close())

	// Backup: exactly one archive, under its fixed name, and nothing else.
	must(t, takeBackup(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	sameTree(t, "backup", tree(t, l.dir), "before.vbackup")
	first, err := os.ReadFile(l.archive)
	must(t, err)
	// Re-entry keeps the archive that is there.
	must(t, takeBackup(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	again, err := os.ReadFile(l.archive)
	must(t, err)
	if string(first) != string(again) {
		t.Fatal("a second backup call replaced the archive")
	}

	// The candidate writes; the first rollback.
	candidateRunsAgain(t, l, "candidate.wrote")
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	sameTree(t, "rollback", tree(t, l.dir), "before.vbackup", "restore-ready", "restored-*/", "restored-*/database.lock", "failed.db", "failed.db.audit-anchor")
	raw, err := os.ReadFile(filepath.Join(l.dir, "restore-ready"))
	must(t, err)
	var fields map[string]json.RawMessage
	must(t, json.Unmarshal(raw, &fields))
	var head map[string]json.RawMessage
	must(t, json.Unmarshal(fields["Head"], &head))
	if keys := mapKeys(fields); !slices.Equal(keys, []string{"Head", "Stage"}) {
		t.Fatalf("receipt fields %q", keys)
	}
	if keys := mapKeys(head); !slices.Equal(keys, []string{"Hash", "Instance", "Schema", "Seq"}) {
		t.Fatalf("receipt head fields %q", keys)
	}

	// Re-entry changes nothing.
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	sameTree(t, "rollback re-entry", tree(t, l.dir), "before.vbackup", "restore-ready", "restored-*/", "restored-*/database.lock", "failed.db", "failed.db.audit-anchor")

	// The candidate runs again: a second generation, in g1.
	candidateRunsAgain(t, l, "candidate.second")
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	sameTree(t, "second generation", tree(t, l.dir), "before.vbackup", "restore-ready", "restored-*/", "restored-*/database.lock", "failed.db", "failed.db.audit-anchor",
		"g1/", "g1/restore-ready", "g1/restored-*/", "g1/restored-*/database.lock", "g1/failed.db", "g1/failed.db-shm", "g1/failed.db-wal", "g1/failed.db.audit-anchor")

	// Inspection reads, leaves no scratch behind and reports the same facts.
	f := inspect(t, l)
	if !f.ArchiveOK || f.Class != "backup" || f.Instance != l.instance || f.ArchiveInstance != l.instance || f.ArchiveVersion != "1.0.0" || f.Detail != "" {
		t.Fatalf("facts %+v", f)
	}
	sameTree(t, "inspect", tree(t, l.dir), "before.vbackup", "restore-ready", "restored-*/", "restored-*/database.lock", "failed.db", "failed.db.audit-anchor",
		"g1/", "g1/restore-ready", "g1/restored-*/", "g1/restored-*/database.lock", "g1/failed.db", "g1/failed.db-shm", "g1/failed.db-wal", "g1/failed.db.audit-anchor")
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("rollback marker count %d", n)
	}
	// Nothing was written beside the live database except its own files.
	var beside []string
	for _, name := range tree(t, l.data) {
		if !strings.HasPrefix(name, l.tx.ID+"/") && name != l.tx.ID+"/" {
			beside = append(beside, name)
		}
	}
	sameTree(t, "data directory", beside, "kek", "vernimp.db", "vernimp.db.audit-anchor")
}

func mapKeys(m map[string]json.RawMessage) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
