package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	combinedReceiptFile    = "combined.receipt"
	combinedReceiptFormat  = "combined-backup-receipt-v1"
	combinedDraftPurpose   = "migration combined backup draft v1"
	combinedReceiptPurpose = "migration combined backup rehearsed v1"
	maxCombinedReceipt     = 16 << 10
)

var (
	combinedAttemptID  = regexp.MustCompile(`^split_[a-f0-9]{24}$`)
	combinedTenantID   = regexp.MustCompile(`^tenant_[a-f0-9]{24}$`)
	combinedAdminID    = regexp.MustCompile(`^usr_[a-f0-9]{24}$`)
	errCombinedReceipt = errors.New("the combined migration backup receipt could not be confirmed; inspect the original attempt")
)

// CombinedReceiptBinding must come from the independently retained migration
// intent, not from a receipt. AttemptID is a store.NewID("split") identifier.
// ServerVersion and ChainHead describe the source BEFORE backup publication.
// The named administrator is an identity binding, not a grant or a role check.
type CombinedReceiptBinding struct {
	AttemptID, InstanceID, ServerVersion string
	ChainHead                            audit.Head
	TenantID, TenantName, AdminID        string
}

// CombinedReceiptOptions borrows the installation vault and the private
// CreateCombined output directory under the caller's exclusive offline locks.
type CombinedReceiptOptions struct {
	Expected     CombinedReceiptBinding
	Out          string
	Installation *vault.Vault
	Clock        clock.Clock
}

type combinedReceipt struct {
	Format          string
	KeyVersion      uint32
	Binding         CombinedReceiptBinding
	DirectorySHA256 string
	Record          Record
	ArchiveSHA256   string
}

func (opt CombinedReceiptOptions) valid() bool {
	b := opt.Expected
	return opt.Installation != nil && opt.Installation.CurrentVersion() != 0 && opt.Clock != nil &&
		validCombinedSource(b.InstanceID, b.ServerVersion, b.ChainHead) && combinedAttemptID.MatchString(b.AttemptID) &&
		combinedTenantID.MatchString(b.TenantID) && combinedAdminID.MatchString(b.AdminID) &&
		utf8.ValidString(b.TenantName) && strings.TrimSpace(b.TenantName) != "" && !strings.ContainsRune(b.TenantName, 0) &&
		utf8.ValidString(b.ServerVersion) && !strings.ContainsRune(b.ServerVersion, 0) && privateCombinedDir(opt.Out)
}

// RecordCombinedReceipt accepts only a confirmed CreateCombined result. It
// never creates another archive or replaces an existing receipt. Even a failed
// call may have linked the final file: reconcile under the same offline hold.
func RecordCombinedReceipt(ctx context.Context, source *sql.Tx, opt CombinedReceiptOptions, record Record, archiveSHA256 string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if source == nil || !opt.valid() {
		return errCombinedReceipt
	}
	r := combinedReceipt{Format: combinedReceiptFormat, KeyVersion: opt.Installation.CurrentVersion(),
		Binding: opt.Expected, DirectorySHA256: digest([]byte(opt.Out)), Record: record, ArchiveSHA256: archiveSHA256}
	body, err := json.Marshal(r)
	if err != nil || len(body) > maxCombinedReceipt-sha256.Size {
		return errCombinedReceipt
	}
	return receiptResult(ctx, opt.publish(ctx, source, body))
}

// CheckCombinedReceipt rechecks the archived bytes, exact source audit tail and
// isolated restore using only a completed receipt. The source is the same fresh,
// verified query_only transaction required by CheckCombined. No activation or
// staging authority follows from success. No pending file is ever promoted.
func CheckCombinedReceipt(ctx context.Context, source *sql.Tx, opt CombinedReceiptOptions) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if source == nil || !opt.valid() {
		return errCombinedReceipt
	}
	return receiptResult(ctx, opt.prove(ctx, source, filepath.Join(opt.Out, combinedReceiptFile), combinedReceiptPurpose, nil))
}

func receiptResult(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errCombinedReceipt
	}
	return nil
}

func (opt CombinedReceiptOptions) publish(ctx context.Context, source *sql.Tx, body []byte) (result error) {
	final := filepath.Join(opt.Out, combinedReceiptFile)
	if _, err := os.Lstat(final); err == nil {
		if err := opt.prove(ctx, source, final, combinedReceiptPurpose, body); err != nil {
			return err
		}
		return syncDir(opt.Out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.MkdirTemp(opt.Out, ".combined-receipt-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(stage)) }()
	draft := filepath.Join(stage, "draft")
	if err := opt.write(draft, combinedDraftPurpose, body); err != nil {
		return err
	}
	if err := opt.prove(ctx, source, draft, combinedDraftPurpose, body); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Only the exact, re-read and rehearsed body can acquire a completion MAC.
	ready := filepath.Join(stage, "ready")
	if err := opt.write(ready, combinedReceiptPurpose, body); err != nil {
		return err
	}
	if _, err := opt.read(ready, combinedReceiptPurpose, body); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Link(ready, final); err != nil {
		return err
	}
	if err := syncDir(opt.Out); err != nil {
		return err
	}
	_, err = opt.read(final, combinedReceiptPurpose, body)
	return err
}

func (opt CombinedReceiptOptions) write(path, purpose string, body []byte) error {
	tag, err := opt.Installation.MAC(purpose, body)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(bytes.Clone(body), tag...))
	return errors.Join(err, f.Sync(), f.Close())
}

// Authenticate the bounded raw bytes before decoding. The caller selects the
// purpose and key; the file cannot select a weaker verifier or another attempt.
func (opt CombinedReceiptOptions) read(path, purpose string, expected []byte) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= sha256.Size || st.Size() > maxCombinedReceipt {
		return nil, errCombinedReceipt
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errCombinedReceipt
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errCombinedReceipt
	}
	raw, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if err != nil || int64(len(raw)) != st.Size() {
		return nil, errCombinedReceipt
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(st, after) || after.Size() != st.Size() {
		return nil, errCombinedReceipt
	}
	body := raw[:len(raw)-sha256.Size]
	tag, err := opt.Installation.MAC(purpose, body)
	if err != nil || !hmac.Equal(tag, raw[len(body):]) || (expected != nil && !bytes.Equal(body, expected)) {
		return nil, errCombinedReceipt
	}
	return body, nil
}

func (opt CombinedReceiptOptions) prove(ctx context.Context, source *sql.Tx, path, purpose string, expected []byte) error {
	body, err := opt.read(path, purpose, expected)
	if err != nil {
		return err
	}
	var r combinedReceipt
	if json.Unmarshal(body, &r) != nil || r.Format != combinedReceiptFormat || r.KeyVersion != opt.Installation.CurrentVersion() ||
		r.Binding != opt.Expected || r.DirectorySHA256 != digest([]byte(opt.Out)) {
		return errCombinedReceipt
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(body, canonical) {
		return errCombinedReceipt
	}
	b := r.Binding
	if err := CheckCombined(ctx, source, CheckCombinedOptions{InstanceID: b.InstanceID, ServerVersion: b.ServerVersion,
		Out: opt.Out, ChainHead: b.ChainHead, Record: r.Record, ArchiveSHA256: r.ArchiveSHA256}); err != nil {
		return err
	}
	archive := filepath.Join(opt.Out, r.Record.Name)
	st, err := os.Lstat(archive)
	if err != nil || !st.Mode().IsRegular() || st.Size() != r.Record.SizeBytes {
		return errCombinedReceipt
	}
	if err := RehearseCombined(ctx, RehearseCombinedOptions{From: archive,
		InstanceID: b.InstanceID, ServerVersion: b.ServerVersion, ChainHead: b.ChainHead, ArchiveSHA256: r.ArchiveSHA256,
		Installation: opt.Installation, Clock: opt.Clock}); err != nil {
		return err
	}
	// The rehearsal works on a private copy. Confirm the publication still
	// names the same archive and bytes when that work has finished.
	if err := checkCombinedFile(ctx, archive, st, r.ArchiveSHA256); err != nil {
		return err
	}
	_, err = opt.read(path, purpose, body)
	return err
}
