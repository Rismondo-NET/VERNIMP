package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

// CombinedEvidence identifies the final receipt and archive, including their
// trailers. ArchivePath is the absolute native path, not a path digest.
type CombinedEvidence struct {
	ArchivePath   string
	ReceiptSHA256 [sha256.Size]byte
	ArchiveSHA256 [sha256.Size]byte
}

// ReadCombinedEvidence requires the same independently supplied intent, fresh
// verified query_only Combined snapshot and exclusive offline locks as
// CheckCombinedReceipt. Keep those locks through use of the result. This is
// pre-flip evidence only, not authority to publish, retry or activate.
func ReadCombinedEvidence(ctx context.Context, source *sql.Tx, opt CombinedReceiptOptions) (CombinedEvidence, error) {
	refuse := func() (CombinedEvidence, error) {
		return CombinedEvidence{}, receiptResult(ctx, errCombinedReceipt)
	}
	if ctx.Err() != nil || source == nil || !opt.valid() {
		return refuse()
	}
	pair := opt.pinCombinedPair()
	if pair == nil || CheckCombinedReceipt(ctx, source, opt) != nil || !pair.confirm(ctx) {
		return refuse()
	}
	return pair.evidence, nil
}

// A pin identifies the published files, not the state of the source database.
// Both readers must prove their own audit boundary and rehearse before confirm.
type combinedPair struct {
	publication           CheckCombinedOptions
	evidence              CombinedEvidence
	dir, receipt, archive os.FileInfo
}

func (opt CombinedReceiptOptions) pinCombinedPair() *combinedPair {
	dir := combinedEvidenceEntry(opt.Out, true)
	if dir == nil {
		return nil
	}
	path := filepath.Join(opt.Out, combinedReceiptFile)
	receipt := combinedEvidenceEntry(path, false)
	if receipt == nil || receipt.Size() <= sha256.Size || receipt.Size() > maxCombinedReceipt {
		return nil
	}
	// Authenticate the final receipt before using any name from it.
	body, err := opt.read(path, combinedReceiptPurpose, nil)
	var r combinedReceipt
	if err != nil || json.Unmarshal(body, &r) != nil || r.Format != combinedReceiptFormat ||
		r.KeyVersion != opt.Installation.CurrentVersion() || r.Binding != opt.Expected || r.DirectorySHA256 != digest([]byte(opt.Out)) {
		return nil
	}
	canonical, err := json.Marshal(r)
	b := opt.Expected
	pub := CheckCombinedOptions{InstanceID: b.InstanceID, ServerVersion: b.ServerVersion, Out: opt.Out,
		ChainHead: b.ChainHead, Record: r.Record, ArchiveSHA256: r.ArchiveSHA256}
	if err != nil || !bytes.Equal(body, canonical) || !pub.validRecord() {
		return nil
	}
	out := CombinedEvidence{ArchivePath: filepath.Join(opt.Out, r.Record.Name)}
	archive := combinedEvidenceEntry(out.ArchivePath, false)
	if archive == nil || archive.Size() != r.Record.SizeBytes || os.SameFile(receipt, archive) {
		return nil
	}
	// The archive digest comes from publication. opt.read returned the exact
	// body without its verified, deterministic completion tag.
	n, err := hex.Decode(out.ArchiveSHA256[:], []byte(r.ArchiveSHA256))
	if err != nil || n != sha256.Size {
		return nil
	}
	tag, err := opt.Installation.MAC(combinedReceiptPurpose, body)
	if err != nil {
		return nil
	}
	out.ReceiptSHA256 = sha256.Sum256(append(bytes.Clone(body), tag...))
	pair := &combinedPair{publication: pub, evidence: out, dir: dir, receipt: receipt, archive: archive}
	if !pair.unchanged() {
		return nil
	}
	return pair
}

func (p *combinedPair) unchanged() bool {
	return sameCombinedEntry(p.publication.Out, p.dir) && sameCombinedEntry(filepath.Join(p.publication.Out, combinedReceiptFile), p.receipt) &&
		sameCombinedEntry(p.evidence.ArchivePath, p.archive)
}

func (p *combinedPair) confirm(ctx context.Context) bool {
	return p.unchanged() && checkCombinedFile(ctx, p.evidence.ArchivePath, p.archive, p.publication.ArchiveSHA256) == nil &&
		checkCombinedFile(ctx, filepath.Join(p.publication.Out, combinedReceiptFile), p.receipt, hex.EncodeToString(p.evidence.ReceiptSHA256[:])) == nil &&
		p.unchanged() && ctx.Err() == nil
}

// Capture identity from an opened handle before rehearsal, not a later lookup
// of the path. Do not follow a symlink in place of either regular file or dir.
func combinedEvidenceEntry(path string, dir bool) os.FileInfo {
	st, err := os.Lstat(path)
	if err != nil || (dir && !st.IsDir()) || (!dir && !st.Mode().IsRegular()) ||
		(runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	opened, err := f.Stat()
	if f.Close() != nil || err != nil || !os.SameFile(st, opened) || !sameCombinedEntry(path, opened) {
		return nil
	}
	return opened
}

func sameCombinedEntry(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(before, after) && sameCombinedState(before, after)
}

// The size of a directory says nothing about its entries, and Windows reports
// it as 0 or as the size of its index for the same unchanged directory.
func sameCombinedState(before, after os.FileInfo) bool {
	return before.Mode() == after.Mode() && (before.IsDir() || before.Size() == after.Size()) && before.ModTime().Equal(after.ModTime())
}
