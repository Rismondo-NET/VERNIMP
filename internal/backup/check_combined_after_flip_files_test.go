package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckCombinedAfterFlipFiles(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	tx, opt, expected := afterFlipReader(t, f)
	other := newFixture(t, "")
	defer other.vault.Zero()
	path := filepath.Join(opt.Out, combinedReceiptFile)
	good, err := os.ReadFile(path)
	must(t, err)
	body := good[:len(good)-sha256.Size]
	for _, mode := range []string{"missing", "draft", "tag", "noncanonical", "wrong vault", "foreign final"} {
		t.Run(mode, func(t *testing.T) {
			candidate, want := opt, expected
			must(t, os.Rename(path, path+".aside"))
			defer func() { must(t, os.Rename(path+".aside", path)) }()
			switch mode {
			case "missing":
				// A matching copy under any other name cannot be promoted.
			case "draft":
				must(t, opt.write(path, combinedDraftPurpose, body))
			case "tag":
				bad := bytes.Clone(good)
				bad[len(bad)-1] ^= 1
				must(t, os.WriteFile(path, bad, 0600))
			case "noncanonical":
				must(t, opt.write(path, combinedReceiptPurpose, append(bytes.Clone(body), ' ')))
			case "wrong vault":
				candidate.Installation = other.vault
				must(t, os.WriteFile(path, good, 0600))
			case "foreign final":
				// The receipt authenticates and all hashes and events match,
				// but this vault cannot authenticate the original archive.
				candidate.Installation = other.vault
				must(t, candidate.write(path, combinedReceiptPurpose, body))
			}
			if mode != "missing" {
				defer func() { must(t, os.Remove(path)) }()
				raw, err := os.ReadFile(path)
				must(t, err)
				want.ReceiptSHA256 = sha256.Sum256(raw)
			}
			if mode == "foreign final" {
				if pair := candidate.pinCombinedPair(); pair == nil || pair.evidence != want || !pair.confirm(t.Context()) {
					t.Fatal("fixture did not isolate the archive authentication check")
				}
			}
			before := setFiles(t, opt.Out)
			refuseReceipt(t, CheckCombinedAfterFlip(t.Context(), tx, candidate, want))
			if !maps.Equal(before, setFiles(t, opt.Out)) {
				t.Fatal("published or repaired disputed evidence")
			}
		})
	}
	archive := expected.ArchivePath
	raw, err := os.ReadFile(archive)
	must(t, err)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(archive, raw, 0600))
	before := setFiles(t, opt.Out)
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
	if !maps.Equal(before, setFiles(t, opt.Out)) {
		t.Fatal("repaired archive trailer")
	}
	must(t, os.Rename(archive, archive+".aside"))
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
	must(t, os.Mkdir(archive, 0700))
	refuseReceipt(t, CheckCombinedAfterFlip(f.ctx, tx, opt, expected))
}

func TestCheckCombinedAfterFlipRehearsal(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	tx, opt, expected := afterFlipReader(t, f)
	for _, mode := range []string{"receipt bytes", "archive bytes", "identical replacement", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			path := filepath.Join(opt.Out, combinedReceiptFile)
			if mode == "archive bytes" {
				path = expected.ArchivePath
			}
			original, err := os.ReadFile(path)
			must(t, err)
			before, err := os.Lstat(path)
			must(t, err)
			dir, err := os.Lstat(opt.Out)
			must(t, err)
			files := setFiles(t, opt.Out)
			hook := &combinedReceiptClock{Clock: f.clk, once: func() {
				switch mode {
				case "cancel":
					cancel()
					return
				case "identical replacement":
					must(t, os.Rename(path, filepath.Join(t.TempDir(), "old")))
					must(t, os.WriteFile(path, original, 0600))
					must(t, os.Chtimes(opt.Out, dir.ModTime(), dir.ModTime()))
				default:
					bad := bytes.Clone(original)
					bad[len(bad)-1] ^= 1
					must(t, os.WriteFile(path, bad, 0600))
					files[path] = digest(bad)
				}
				must(t, os.Chtimes(path, before.ModTime(), before.ModTime()))
			}}
			candidate := opt
			candidate.Clock = hook
			err = CheckCombinedAfterFlip(ctx, tx, candidate, expected)
			if mode == "cancel" {
				if err != context.Canceled {
					t.Fatal("missing rehearsal cancellation")
				}
			} else {
				refuseReceipt(t, err)
			}
			if hook.once != nil || !maps.Equal(files, setFiles(t, opt.Out)) {
				t.Fatal("missed rehearsal or modified evidence")
			}
			// Prepare the original synthetic bytes for the next independent case.
			if mode == "receipt bytes" || mode == "archive bytes" {
				must(t, os.WriteFile(path, original, 0600))
			}
		})
	}
}
