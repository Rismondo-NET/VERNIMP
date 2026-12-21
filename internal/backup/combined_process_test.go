package backup

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	combinedChildMarker     = "combined-receipt-test-child"
	combinedInterruptedExit = 74
)

func TestCombinedReceiptProcessChange(t *testing.T) {
	if len(os.Args) >= 4 && os.Args[len(os.Args)-3] == "--" && os.Args[len(os.Args)-2] == combinedChildMarker {
		combinedProcessChild(t, os.Args[len(os.Args)-1])
		return
	}
	limitBackup(t)
	for _, scenario := range []string{"interrupted", "complete"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			key := make([]byte, vault.KeySize)
			defer clear(key)
			_, err := rand.Read(key)
			must(t, err)
			// Pin all inputs before either process starts. No record, archive
			// digest, receipt bytes or post-backup head cross this boundary.
			binding := combinedProcessSource(t, root, key)
			runCombinedProcess(t, root, key, binding, "write-"+scenario)
			out := filepath.Join(root, "migration")
			files := setFiles(t, out)
			_, hasReceipt := files[filepath.Join(out, combinedReceiptFile)]
			want := 2 // root directory and one archive
			if scenario == "complete" {
				want++
			}
			if len(files) != want || archiveCount(t, out) != 1 || hasReceipt != (scenario == "complete") {
				t.Fatal("unexpected publication state after writer exit")
			}
			published := make(map[string]os.FileInfo)
			for path := range files {
				st, err := os.Lstat(path)
				must(t, err)
				published[path] = st
			}
			path := filepath.Join(root, "source.db")
			read := func(phase string) {
				t.Helper()
				before := combinedSourceDigests(t, path)
				runCombinedProcess(t, root, key, binding, phase)
				if !maps.Equal(before, combinedSourceDigests(t, path)) || !maps.Equal(files, setFiles(t, out)) {
					t.Fatal("reader changed source, anchor or publication")
				}
				for name, old := range published {
					st, err := os.Lstat(name)
					if err != nil || !os.SameFile(old, st) || !old.ModTime().Equal(st.ModTime()) {
						t.Fatal("reader replaced or rewrote published evidence")
					}
				}
			}
			read("read-" + scenario)
			if scenario == "complete" {
				// An independently appended, valid later event must be visible to
				// another reader. Do not create or record the backup a second time.
				db, err := store.OpenExisting(t.Context(), path)
				must(t, err)
				err = audit.New(db, combinedProcessClock()).Append(t.Context(), audit.Event{Actor: "system", Action: "fixture.later"})
				must(t, errors.Join(err, db.Close()))
				read("read-drift")
			}
		})
	}
}

// After abrupt exit committed events may still reside in the WAL. Ignore
// the transient shared-memory index and an empty WAL created by SQLite.
func combinedSourceDigests(t *testing.T, path string) map[string]string {
	t.Helper()
	digests := make(map[string]string)
	for _, suffix := range []string{"", ".audit-anchor", "-wal"} {
		st, err := os.Lstat(path + suffix)
		if suffix == "-wal" && (errors.Is(err, os.ErrNotExist) || (err == nil && st.Size() == 0)) {
			continue
		}
		must(t, err)
		digests[suffix], err = fileDigest(t.Context(), path+suffix)
		must(t, err)
	}
	return digests
}

func combinedProcessClock() *clock.Fake {
	return clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
}

func combinedProcessSource(t *testing.T, root string, key []byte) CombinedReceiptBinding {
	t.Helper()
	ctx, clk := t.Context(), combinedProcessClock()
	b := CombinedReceiptBinding{AttemptID: store.NewID("split"), InstanceID: store.NewID("inst"), ServerVersion: "0.1.36",
		TenantID: store.NewID("tenant"), TenantName: "Synthetic tenant", AdminID: store.NewID("usr")}
	must(t, os.Mkdir(filepath.Join(root, "migration"), 0700))
	path := filepath.Join(root, "source.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	must(t, err)
	defer func() { must(t, db.Close()) }()
	v, err := vault.New(1, key)
	must(t, err)
	defer v.Zero()
	must(t, (&keystore.Keystore{Vault: v, Clock: clk}).CheckKEK(ctx, db))
	must(t, store.CreateInstance(ctx, db.SQL(), b.InstanceID, clk.Now()))
	must(t, store.CreateUser(ctx, db.SQL(), store.User{ID: b.AdminID, Username: "fixture", Role: "admin", Created: clk.Now()}))
	aud := audit.New(db, clk)
	must(t, aud.Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: b.InstanceID}))
	b.ChainHead, err = aud.Head(ctx)
	must(t, err)
	must(t, os.WriteFile(path+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", b.ChainHead.Seq, b.ChainHead.Hash, clk.Now().Unix()), 0600))
	return b
}

func runCombinedProcess(t *testing.T, root string, key []byte, binding CombinedReceiptBinding, phase string) {
	t.Helper()
	exe, err := os.Executable()
	must(t, err)
	data, err := json.Marshal(binding)
	must(t, err)
	ctx, cancel := clock.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCombinedReceiptProcessChange$", "--", combinedChildMarker, phase)
	cmd.Dir = root
	scratch := t.TempDir()
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch, "GOMAXPROCS=2"}
	cmd.Stdin = io.MultiReader(bytes.NewReader(key), bytes.NewReader(data))
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run() // reader only starts after writer termination
	if ctx.Err() != nil {
		t.Fatalf("%s exceeded the process deadline", phase)
	}
	if phase == "write-interrupted" {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != combinedInterruptedExit {
			t.Fatal("writer did not stop before recording the receipt")
		}
	} else if err != nil {
		t.Fatalf("%s child failed", phase)
	}
	if !bytes.Contains(out.Bytes(), []byte(combinedChildMarker+":"+phase+"\n")) {
		t.Fatalf("%s child did not confirm its checks", phase)
	}
	checkCombinedScratch(t, scratch)
}

func checkCombinedScratch(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "vernimp-rehearse-combined-") {
			t.Fatal("isolated rehearsal directory survived the check")
		}
	}
}

func combinedProcessChild(t *testing.T, phase string) {
	root, err := os.Getwd()
	must(t, err)
	key := make([]byte, vault.KeySize)
	if _, err := io.ReadFull(os.Stdin, key); err != nil {
		clear(key)
		t.Fatal("missing synthetic vault input")
	}
	v, err := vault.New(1, key)
	clear(key)
	must(t, err)
	defer v.Zero()
	opt := CombinedReceiptOptions{Installation: v, Clock: combinedProcessClock(), Out: filepath.Join(root, "migration")}
	if json.NewDecoder(os.Stdin).Decode(&opt.Expected) != nil || !opt.valid() {
		t.Fatal("invalid independent source binding")
	}
	ctx, path, b := t.Context(), filepath.Join(root, "source.db"), opt.Expected
	confirm := func() {
		_, err := io.WriteString(os.Stdout, combinedChildMarker+":"+phase+"\n")
		must(t, err)
	}
	switch phase {
	case "write-interrupted", "write-complete":
		db, err := store.OpenExisting(ctx, path)
		must(t, err)
		r, sum, err := CreateCombined(ctx, CreateCombinedOptions{Source: db, Installation: v, Clock: opt.Clock,
			Out: opt.Out, InstanceID: b.InstanceID, ServerVersion: b.ServerVersion, ChainHead: b.ChainHead})
		must(t, err)
		if !r.Authenticated || r.ChainHead != b.ChainHead || !digestPattern.MatchString(sum) {
			t.Fatal("writer lacked confirmed backup evidence")
		}
		if phase == "write-interrupted" {
			// Simulate abrupt exit with the source still open and the archive
			// confirmed, before the first receipt call. No deferred DB close.
			v.Zero()
			confirm()
			os.Exit(combinedInterruptedExit)
		}
		must(t, db.Close())
		tx := combinedProcessSnapshot(t, path, opt, false)
		must(t, RecordCombinedReceipt(ctx, tx, opt, r, sum))
		must(t, tx.Rollback())
	case "read-interrupted", "read-complete", "read-drift":
		tx := combinedProcessSnapshot(t, path, opt, phase == "read-drift")
		checkCombinedScratch(t, os.TempDir())
		observed := false
		opt.Clock = &combinedReceiptClock{Clock: opt.Clock, once: func() {
			// During markRestore, verify that its writable target exists in
			// this child's scratch directory, distinct from the actual source.
			entries, err := os.ReadDir(os.TempDir())
			must(t, err)
			for _, entry := range entries {
				if !strings.HasPrefix(entry.Name(), "vernimp-rehearse-combined-") {
					continue
				}
				copyPath := filepath.Join(os.TempDir(), entry.Name(), "restored.sqlite")
				st, err := os.Lstat(copyPath)
				must(t, err)
				source, err := os.Lstat(path)
				must(t, err)
				if observed || !entry.IsDir() || !st.Mode().IsRegular() || st.Size() == 0 || os.SameFile(st, source) {
					t.Fatal("restore not confined to one disposable copy")
				}
				observed = true
			}
		}}
		err := CheckCombinedReceipt(ctx, tx, opt)
		if phase == "read-complete" {
			must(t, err)
		} else {
			refuseReceipt(t, err)
		}
		if observed != (phase == "read-complete") {
			t.Fatal("unexpected isolated rehearsal state")
		}
		checkCombinedScratch(t, os.TempDir())
		var changes int
		must(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&changes))
		if changes != 0 {
			t.Fatal("reader modified source transaction")
		}
		must(t, tx.Rollback())
	default:
		t.Fatal("unknown receipt test phase")
	}
	confirm()
}

func combinedProcessSnapshot(t *testing.T, path string, opt CombinedReceiptOptions, drift bool) *sql.Tx {
	t.Helper()
	ctx, b := t.Context(), opt.Expected
	tx := combinedReadTx(t, path)
	var readOnly int
	must(t, tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly))
	must(t, VerifyCurrentSchema(ctx, tx))
	version, err := store.LatestSchemaVersion()
	must(t, err)
	must(t, updateSource(ctx, tx, b.InstanceID, store.DatabaseRole{Role: "combined"}, version))
	ok, err := (&keystore.Keystore{Vault: opt.Installation}).ProveKEK(ctx, tx)
	must(t, err)
	anchor, err := readAnchor(path + ".audit-anchor")
	must(t, err)
	if readOnly != 1 || !ok || !bytes.Equal(anchor, fmt.Appendf(nil, "%d %s %d\n", b.ChainHead.Seq, b.ChainHead.Hash, combinedProcessClock().Now().Unix())) {
		t.Fatal("unexpected source snapshot or anchor")
	}
	must(t, audit.CheckSnapshot(ctx, tx, b.ChainHead.Seq, b.ChainHead.Hash))
	// Even on interruption the archive must have committed both publication
	// events. A missing receipt must not be confused with a missing backup.
	var tail, intents, completed, later int
	must(t, tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE seq=? AND action=?),
		count(*) FILTER (WHERE seq=? AND action=?), count(*) FILTER (WHERE seq=? AND action='fixture.later')
		FROM main.audit_log WHERE seq>?`, b.ChainHead.Seq+1, combinedIntent, b.ChainHead.Seq+2, combinedCreated,
		b.ChainHead.Seq+3, b.ChainHead.Seq).Scan(&tail, &intents, &completed, &later))
	if intents != 1 || completed != 1 || tail != 2+later || (later == 1) != drift {
		t.Fatal("fresh snapshot did not see the expected audit boundary")
	}
	return tx
}
