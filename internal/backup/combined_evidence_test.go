package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func rejectCombinedEvidence(t *testing.T, ctx context.Context, tx *sql.Tx, opt CombinedReceiptOptions) {
	t.Helper()
	got, err := ReadCombinedEvidence(ctx, tx, opt)
	want := errCombinedReceipt
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if got != (CombinedEvidence{}) || err != want {
		t.Fatal("expected no path or digests and a neutral refusal or cancellation")
	}
}

func TestCombinedEvidenceCompleteFiles(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	files := setFiles(t, opt.Out)
	rejectCombinedEvidence(t, f.ctx, tx, opt)
	if !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("published a missing receipt")
	}
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	must(t, tx.Rollback())
	tx = combinedReadTx(t, f.dbPath)
	before, err := f.aud.Head(f.ctx)
	must(t, err)
	files = setFiles(t, opt.Out)
	path := filepath.Join(opt.Out, r.Name)
	archive, err := os.ReadFile(path)
	must(t, err)
	receipt, err := os.ReadFile(filepath.Join(opt.Out, combinedReceiptFile))
	must(t, err)
	want := CombinedEvidence{ArchivePath: path, ArchiveSHA256: sha256.Sum256(archive), ReceiptSHA256: sha256.Sum256(receipt)}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || hex.EncodeToString(want.ArchiveSHA256[:]) != sum ||
		want.ArchiveSHA256 == sha256.Sum256(archive[:len(archive)-2*sha256.Size]) ||
		want.ReceiptSHA256 == sha256.Sum256(receipt[:len(receipt)-sha256.Size]) {
		t.Fatal("fixture does not distinguish full files from their bodies")
	}
	for range 2 {
		got, err := ReadCombinedEvidence(f.ctx, tx, opt)
		must(t, err)
		if got != want {
			t.Fatal("wrong archive path or incomplete file digest")
		}
	}
	var changes int
	must(t, tx.QueryRowContext(f.ctx, `SELECT total_changes()`).Scan(&changes))
	after, err := f.aud.Head(f.ctx)
	must(t, err)
	if changes != 0 || before != after || !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("read changed the source or publication")
	}
}

func TestCombinedEvidenceIndependentSource(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	files := setFiles(t, opt.Out)
	rejectCombinedEvidence(t, f.ctx, nil, opt)
	writable, err := f.db.SQL().BeginTx(f.ctx, nil)
	must(t, err)
	rejectCombinedEvidence(t, f.ctx, writable, opt)
	must(t, writable.Rollback())
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	rejectCombinedEvidence(t, ctx, tx, opt)
	bad := opt
	bad.Expected.AttemptID = store.NewID("split")
	rejectCombinedEvidence(t, f.ctx, tx, bad)
	bad = opt
	bad.Out = "."
	rejectCombinedEvidence(t, f.ctx, tx, bad)
	other := newFixture(t, "")
	defer other.vault.Zero()
	bad = opt
	bad.Installation = other.vault
	rejectCombinedEvidence(t, f.ctx, tx, bad)
	must(t, tx.Rollback())
	rejectCombinedEvidence(t, f.ctx, tx, opt)
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
	rejectCombinedEvidence(t, f.ctx, combinedReadTx(t, f.dbPath), opt)
	if !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("source refusal changed publication")
	}
}

func TestCombinedEvidenceInvalidFiles(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	receipt := filepath.Join(opt.Out, combinedReceiptFile)
	archive := filepath.Join(opt.Out, r.Name)
	good, err := os.ReadFile(receipt)
	must(t, err)
	body := good[:len(good)-sha256.Size]
	sign := func(purpose string, b []byte) []byte {
		tag, err := f.vault.MAC(purpose, b)
		must(t, err)
		return append(bytes.Clone(b), tag...)
	}
	var saved combinedReceipt
	must(t, json.Unmarshal(body, &saved))
	saved.Record.Name = "../" + r.Name
	escape, err := json.Marshal(saved)
	must(t, err)
	bad := bytes.Clone(good)
	bad[len(bad)-1] ^= 1
	for name, raw := range map[string][]byte{
		"receipt trailer": bad, "oversize": make([]byte, maxCombinedReceipt+1),
		"draft": sign(combinedDraftPurpose, body), "escape": sign(combinedReceiptPurpose, escape),
		"noncanonical": sign(combinedReceiptPurpose, append(bytes.Clone(body), ' ')),
	} {
		t.Run(name, func(t *testing.T) {
			must(t, os.WriteFile(receipt, raw, 0600))
			files := setFiles(t, opt.Out)
			rejectCombinedEvidence(t, f.ctx, tx, opt)
			if !maps.Equal(files, setFiles(t, opt.Out)) {
				t.Fatal("repaired disputed evidence")
			}
		})
	}
	must(t, os.WriteFile(receipt, good, 0600))
	if runtime.GOOS != "windows" {
		for _, path := range []string{opt.Out, receipt, archive} {
			st, err := os.Lstat(path)
			must(t, err)
			must(t, os.Chmod(path, st.Mode().Perm()|0040))
			rejectCombinedEvidence(t, f.ctx, tx, opt)
			must(t, os.Chmod(path, st.Mode().Perm()))
		}
	}
	raw, err := os.ReadFile(archive)
	must(t, err)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(archive, raw, 0600))
	rejectCombinedEvidence(t, f.ctx, tx, opt)
	must(t, os.Rename(archive, archive+".away"))
	rejectCombinedEvidence(t, f.ctx, tx, opt)
	must(t, os.Mkdir(archive, 0700))
	rejectCombinedEvidence(t, f.ctx, tx, opt)
}

func TestCombinedEvidenceDriftDuringRehearsal(t *testing.T) {
	limitBackup(t)
	newCase := receiptCases(t)
	for _, mode := range []string{"receipt", "archive", "directory", "receipt timestamp", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			tx, opt, r, sum := newCase(t)
			must(t, RecordCombinedReceipt(t.Context(), tx, opt, r, sum))
			files := setFiles(t, opt.Out)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clk := opt.Clock
			hook := &combinedReceiptClock{Clock: clk, once: func() {
				path := filepath.Join(opt.Out, combinedReceiptFile)
				dir, err := os.Lstat(opt.Out)
				must(t, err)
				switch mode {
				case "cancel":
					cancel()
				case "directory":
					// Keep both file identities, replace only their parent.
					old := opt.Out + ".old"
					must(t, os.Rename(opt.Out, old))
					must(t, os.Mkdir(opt.Out, 0700))
					for _, name := range []string{combinedReceiptFile, r.Name} {
						must(t, os.Link(filepath.Join(old, name), filepath.Join(opt.Out, name)))
					}
				case "receipt timestamp":
					stamp := clk.Now().Add(-time.Hour)
					must(t, os.Chtimes(path, stamp, stamp))
				default:
					if mode == "archive" {
						path = filepath.Join(opt.Out, r.Name)
					}
					original, err := os.Lstat(path)
					must(t, err)
					raw, err := os.ReadFile(path)
					must(t, err)
					must(t, os.Rename(path, opt.Out+".old"))
					must(t, os.WriteFile(path, raw, 0600))
					must(t, os.Chtimes(path, original.ModTime(), original.ModTime()))
				}
				// Neither a new timestamp nor a different digest is required
				// to detect a replacement.
				if mode == "directory" || mode == "receipt" || mode == "archive" {
					must(t, os.Chtimes(opt.Out, dir.ModTime(), dir.ModTime()))
				}
			}}
			opt.Clock = hook
			rejectCombinedEvidence(t, ctx, tx, opt)
			if hook.once != nil || !maps.Equal(files, setFiles(t, opt.Out)) {
				t.Fatal("missed rehearsal or altered the published bytes")
			}
		})
	}
}

type fixedEntry struct {
	os.FileInfo
	mode os.FileMode
	size int64
	at   time.Time
}

func (e fixedEntry) Mode() os.FileMode  { return e.mode }
func (e fixedEntry) IsDir() bool        { return e.mode.IsDir() }
func (e fixedEntry) Size() int64        { return e.size }
func (e fixedEntry) ModTime() time.Time { return e.at }

// Under load, Windows answered 4096 and then 0 for the size of an unchanged
// directory, and the conversion stopped for an inspection.
func TestCombinedEntryState(t *testing.T) {
	at := time.Unix(1800000000, 0)
	dir, file := fixedEntry{mode: os.ModeDir | 0700, size: 4096, at: at}, fixedEntry{mode: 0600, size: 10, at: at}
	for name, c := range map[string]struct {
		before, after fixedEntry
		same          bool
	}{
		"directory size":    {dir, fixedEntry{mode: dir.mode, at: at}, true},
		"directory changed": {dir, fixedEntry{mode: dir.mode, size: 4096, at: at.Add(1)}, false},
		"directory mode":    {dir, fixedEntry{mode: os.ModeDir | 0755, size: 4096, at: at}, false},
		"file":              {file, file, true},
		"file size":         {file, fixedEntry{mode: 0600, size: 11, at: at}, false},
		"file changed":      {file, fixedEntry{mode: 0600, size: 10, at: at.Add(1)}, false},
	} {
		if sameCombinedState(c.before, c.after) != c.same {
			t.Errorf("%s: want same=%v", name, c.same)
		}
	}
}
