package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCheckRestartArchiveOffline(t *testing.T) {
	// Close every source handle before moving the synthetic original. Keep
	// TEMP changes serial, confined to this test and outside the publication.
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, record, sum := receiptAttempt(t, f)
	var expected CombinedEvidence
	if !t.Run("publish", func(t *testing.T) {
		tx := combinedReadTx(t, f.dbPath)
		must(t, RecordCombinedReceipt(t.Context(), tx, opt, record, sum))
		var err error
		expected, err = ReadCombinedEvidence(t.Context(), tx, opt)
		must(t, err)
	}) {
		t.Fatal("could not prepare the historical archive pair")
	}
	must(t, f.db.Close())
	must(t, os.Rename(f.dbPath, f.dbPath+".away"))
	source, files := setFiles(t, filepath.Dir(f.dbPath)), setFiles(t, opt.Out)
	work := t.TempDir()
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(name, work)
	}
	path := sha256.Sum256([]byte(expected.ArchivePath))
	for range 2 {
		hook := &combinedReceiptClock{Clock: f.clk, once: func() {
			entries, err := os.ReadDir(work)
			must(t, err)
			if len(entries) != 1 || !entries[0].IsDir() {
				t.Fatal("expected isolated rehearsal directory")
			}
		}}
		opt.Clock = hook
		must(t, CheckRestartArchive(f.ctx, opt, path, expected.ReceiptSHA256, expected.ArchiveSHA256))
		entries, err := os.ReadDir(work)
		must(t, err)
		if hook.once != nil || len(entries) != 0 || !maps.Equal(source, setFiles(t, filepath.Dir(f.dbPath))) || !maps.Equal(files, setFiles(t, opt.Out)) {
			t.Fatal("missing rehearsal, staging left behind or original inputs changed")
		}
	}
}

func TestCheckRestartArchiveIndependentBindings(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	other := newFixture(t, "")
	defer other.vault.Zero()
	opt, _, e := publishedForFlip(t, f)
	files := setFiles(t, opt.Out)
	path := sha256.Sum256([]byte(e.ArchivePath))
	archive, err := os.ReadFile(e.ArchivePath)
	must(t, err)
	receipt, err := os.ReadFile(filepath.Join(opt.Out, combinedReceiptFile))
	must(t, err)
	hook := &combinedReceiptClock{Clock: f.clk, once: func() {}}
	opt.Clock = hook
	for name, hashes := range map[string][3][32]byte{
		"no path":      {{}, e.ReceiptSHA256, e.ArchiveSHA256},
		"no receipt":   {path, {}, e.ArchiveSHA256},
		"no archive":   {path, e.ReceiptSHA256, {}},
		"basename":     {sha256.Sum256([]byte(filepath.Base(e.ArchivePath))), e.ReceiptSHA256, e.ArchiveSHA256},
		"directory":    {sha256.Sum256([]byte(opt.Out)), e.ReceiptSHA256, e.ArchiveSHA256},
		"swapped":      {path, e.ArchiveSHA256, e.ReceiptSHA256},
		"aliased":      {path, e.ReceiptSHA256, e.ReceiptSHA256},
		"receipt body": {path, sha256.Sum256(receipt[:len(receipt)-sha256.Size]), e.ArchiveSHA256},
		"archive body": {path, e.ReceiptSHA256, sha256.Sum256(archive[:len(archive)-2*sha256.Size])},
	} {
		t.Run(name, func(t *testing.T) {
			refuseReceipt(t, CheckRestartArchive(t.Context(), opt, hashes[0], hashes[1], hashes[2]))
		})
	}
	check := func(ctx context.Context, o CombinedReceiptOptions) error {
		return CheckRestartArchive(ctx, o, path, e.ReceiptSHA256, e.ArchiveSHA256)
	}
	for name, change := range map[string]func(*CombinedReceiptOptions){
		"attempt":  func(o *CombinedReceiptOptions) { o.Expected.AttemptID = store.NewID("split") },
		"instance": func(o *CombinedReceiptOptions) { o.Expected.InstanceID = other.id },
		"version":  func(o *CombinedReceiptOptions) { o.Expected.ServerVersion += ".other" },
		"head":     func(o *CombinedReceiptOptions) { o.Expected.ChainHead.Hash = digest(nil) },
		"rows":     func(o *CombinedReceiptOptions) { o.Expected.ChainHead.Rows++ },
		"tenant":   func(o *CombinedReceiptOptions) { o.Expected.TenantID = store.NewID("tenant") },
		"name":     func(o *CombinedReceiptOptions) { o.Expected.TenantName += " II" },
		"admin":    func(o *CombinedReceiptOptions) { o.Expected.AdminID = store.NewID("usr") },
		"out":      func(o *CombinedReceiptOptions) { o.Out += string(os.PathSeparator) + "." },
		"relative": func(o *CombinedReceiptOptions) { o.Out = "." },
		"key":      func(o *CombinedReceiptOptions) { o.Installation = other.vault },
		"no key":   func(o *CombinedReceiptOptions) { o.Installation = nil },
		"no clock": func(o *CombinedReceiptOptions) { o.Clock = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			change(&bad)
			refuseReceipt(t, check(t.Context(), bad))
		})
	}
	var absent context.Context
	refuseReceipt(t, check(absent, opt))
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if check(ctx, opt) != context.Canceled || !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("lost cancellation or changed published evidence")
	}
	moved := opt
	moved.Out = filepath.Join(t.TempDir(), "relocated")
	must(t, os.Rename(opt.Out, moved.Out))
	newPath := filepath.Join(moved.Out, filepath.Base(e.ArchivePath))
	refuseReceipt(t, CheckRestartArchive(f.ctx, moved, sha256.Sum256([]byte(newPath)), e.ReceiptSHA256, e.ArchiveSHA256))
	if hook.once == nil {
		t.Fatal("rehearsed before matching independent inputs")
	}
}

func TestCheckRestartArchivePair(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, _, e := publishedForFlip(t, f)
	path := sha256.Sum256([]byte(e.ArchivePath))
	receiptPath := filepath.Join(opt.Out, combinedReceiptFile)
	reject := func(t *testing.T, r, a [32]byte) {
		t.Helper()
		before := setFiles(t, opt.Out)
		refuseReceipt(t, CheckRestartArchive(t.Context(), opt, path, r, a))
		if !maps.Equal(before, setFiles(t, opt.Out)) {
			t.Fatal("repaired or replaced disputed files")
		}
	}
	for _, file := range []string{receiptPath, e.ArchivePath} {
		must(t, os.Rename(file, file+".away"))
		reject(t, e.ReceiptSHA256, e.ArchiveSHA256)
		must(t, os.Rename(file+".away", file))
	}
	receipt, err := os.ReadFile(receiptPath)
	must(t, err)
	body := receipt[:len(receipt)-sha256.Size]
	var original combinedReceipt
	must(t, json.Unmarshal(body, &original))
	sign := func(b []byte, purpose string) []byte {
		tag, err := f.vault.MAC(purpose, b)
		must(t, err)
		return append(bytes.Clone(b), tag...)
	}
	badTag := bytes.Clone(receipt)
	badTag[len(badTag)-1] ^= 1
	badTime := original
	badTime.Record.CreatedAt = badTime.Record.CreatedAt.Add(time.Second)
	changed, err := json.Marshal(badTime)
	must(t, err)
	for name, raw := range map[string][]byte{
		"tag": badTag, "draft": sign(body, combinedDraftPurpose),
		"noncanonical": sign(append(bytes.Clone(body), ' '), combinedReceiptPurpose),
		"record time":  sign(changed, combinedReceiptPurpose),
	} {
		t.Run(name, func(t *testing.T) {
			must(t, os.WriteFile(receiptPath, raw, 0600))
			// Even a matching external file hash cannot replace validation.
			reject(t, sha256.Sum256(raw), e.ArchiveSHA256)
		})
	}
	must(t, os.WriteFile(receiptPath, receipt, 0600))
	archive, err := os.ReadFile(e.ArchivePath)
	must(t, err)
	archive[len(archive)-1] ^= 1
	must(t, os.WriteFile(e.ArchivePath, archive, 0600))
	reject(t, e.ReceiptSHA256, e.ArchiveSHA256)
	// Give the corrupted trailer matching outer commitments and a valid
	// receipt. Metadata and full-file hash pass, archive authentication must not.
	original.ArchiveSHA256 = digest(archive)
	changed, err = json.Marshal(original)
	must(t, err)
	raw := sign(changed, combinedReceiptPurpose)
	must(t, os.WriteFile(receiptPath, raw, 0600))
	pair := opt.pinCombinedPair()
	version, err := store.LatestSchemaVersion()
	must(t, err)
	if pair == nil || pair.publication.checkArchive(f.ctx, version) != nil || !pair.confirm(f.ctx) {
		t.Fatal("expected internally consistent outer evidence")
	}
	reject(t, sha256.Sum256(raw), sha256.Sum256(archive))
}

func TestCheckRestartArchiveDuringRehearsal(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, _, e := publishedForFlip(t, f)
	path := sha256.Sum256([]byte(e.ArchivePath))
	for _, mode := range []string{"receipt bytes", "archive bytes", "same bytes new identity", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			file := filepath.Join(opt.Out, combinedReceiptFile)
			if mode == "archive bytes" {
				file = e.ArchivePath
			}
			original, err := os.ReadFile(file)
			must(t, err)
			pinned := opt.pinCombinedPair()
			if pinned == nil || pinned.evidence != e {
				t.Fatal("missing intact input pair")
			}
			files := setFiles(t, opt.Out)
			hook := &combinedReceiptClock{Clock: f.clk, once: func() {
				if mode == "cancel" {
					cancel()
					return
				}
				st, err := os.Lstat(file)
				must(t, err)
				raw := bytes.Clone(original)
				if mode == "same bytes new identity" {
					must(t, os.Rename(file, opt.Out+".old"))
				} else {
					raw[len(raw)-1] ^= 1
					files[file] = digest(raw)
					t.Cleanup(func() { must(t, os.WriteFile(file, original, 0600)) })
				}
				must(t, os.WriteFile(file, raw, 0600))
				must(t, os.Chtimes(file, st.ModTime(), st.ModTime()))
				if mode == "same bytes new identity" {
					must(t, os.Chtimes(opt.Out, pinned.dir.ModTime(), pinned.dir.ModTime()))
				} else if !pinned.unchanged() {
					t.Fatal("test must preserve file identities, sizes and timestamps")
				}
			}}
			candidate := opt
			candidate.Clock = hook
			err = CheckRestartArchive(ctx, candidate, path, e.ReceiptSHA256, e.ArchiveSHA256)
			if mode == "cancel" {
				if err != context.Canceled {
					t.Fatal("lost cancellation during rehearsal")
				}
			} else {
				refuseReceipt(t, err)
			}
			if hook.once != nil || !maps.Equal(files, setFiles(t, opt.Out)) {
				t.Fatal("missing rehearsal or changed evidence after interruption")
			}
		})
	}
}
