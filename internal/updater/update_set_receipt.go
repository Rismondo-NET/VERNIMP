package updater

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Neither the per-file before.vset nor the backup package's <id>.vset.
// A draft left by a crash must never authenticate as a completed rehearsal.
const (
	updateSetReceiptFile    = "before.update-set"
	updateSetDraftPurpose   = "updater archive set draft v1"
	updateSetReceiptPurpose = "updater rehearsed archive set v1"
	updateSetFormat         = "update-set-receipt-v1"
)

// The full ordered inventory is in Set.Members. PlatformPublication is the
// original opaque journal entry, not a digest or a reconstructed intent.
type updateSetReceipt struct {
	Format                               string
	KeyVersion                           uint32
	RequestID, InstanceID, ServerVersion string
	Set                                  backup.UpdateSet
}

type updateCellIdentity struct {
	instance   string
	generation int
}

// The caller pins these independently under the offline locks, including all
// suspended cells. No database handle, live path or per-tenant key is needed
// on readback. The private transaction directory must remain exclusively held.
type updateSetProof struct {
	t            transaction
	dir          string
	cells        map[string]updateCellIdentity
	installation *vault.Vault
	clk          clock.Clock
}

func (p updateSetProof) valid() bool {
	if p.installation == nil || p.installation.CurrentVersion() == 0 || p.clk == nil || len(p.cells) == 0 ||
		!jobID.MatchString(p.t.ID) || p.t.Instance == "" || p.t.Version == "" ||
		!filepath.IsAbs(p.dir) || filepath.Clean(p.dir) != p.dir {
		return false
	}
	// Never interpret an empty archive on inspection as a split transaction.
	if !(p.t.Action == actionBackup && p.t.Archive == "" ||
		(p.t.Action == actionInspect || p.t.Action == actionRestore) && p.t.Archive == updateSetReceiptFile) {
		return false
	}
	st, err := os.Lstat(p.dir)
	if err != nil || !st.IsDir() {
		return false
	}
	for _, name := range []string{"before.vbackup", setReceiptFile, setPlanFile} {
		if _, err := os.Lstat(filepath.Join(p.dir, name)); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

func (p updateSetProof) matches(r updateSetReceipt) bool {
	if r.Format != updateSetFormat || r.KeyVersion != p.installation.CurrentVersion() ||
		r.RequestID != p.t.ID || r.InstanceID != p.t.Instance || r.ServerVersion != p.t.Version ||
		r.Set.PlatformPublication == "" || len(r.Set.Members) != len(p.cells)+1 {
		return false
	}
	platform := false
	for i, m := range r.Set.Members {
		if i > 0 && m.Target <= r.Set.Members[i-1].Target {
			return false
		}
		if m.Target == platformMember {
			if m.InstanceID != p.t.Instance || m.Generation != 0 {
				return false
			}
			platform = true
			continue
		}
		c, ok := p.cells[m.Target]
		if !ok || !tenantIDRE.MatchString(m.Target) || c.instance != m.InstanceID || c.generation != m.Generation || m.Generation < 1 {
			return false
		}
	}
	return platform
}

// Authenticate the exact bounded bytes before decoding. Canonical equality
// also rejects duplicate fields, alternate spellings and trailing whitespace.
func (p updateSetProof) read(path, purpose string, expected []byte) (backup.UpdateSet, error) {
	var zero backup.UpdateSet
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= sha256.Size || st.Size() > maxSetFile {
		return zero, errSetReceipt
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, errSetReceipt
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return zero, errSetReceipt
	}
	raw, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if err != nil || int64(len(raw)) != st.Size() {
		return zero, errSetReceipt
	}
	body := raw[:len(raw)-sha256.Size]
	tag, err := p.installation.MAC(purpose, body)
	if err != nil || !hmac.Equal(tag, raw[len(body):]) || (expected != nil && !bytes.Equal(body, expected)) {
		return zero, errSetReceipt
	}
	var r updateSetReceipt
	if json.Unmarshal(body, &r) != nil || !p.matches(r) {
		return zero, errSetReceipt
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, body) {
		return zero, errSetReceipt
	}
	return r.Set, nil
}

// check is the offline re-entry point. Always use the on-disk evidence for
// both checks. OpenUpdateSet alone does not prove the platform self-intent.
func (p updateSetProof) check(ctx context.Context) error {
	if !p.valid() {
		return errSetReceipt
	}
	return p.checkFile(ctx, filepath.Join(p.dir, updateSetReceiptFile), updateSetReceiptPurpose, nil)
}

func (p updateSetProof) checkFile(ctx context.Context, path, purpose string, expected []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	set, err := p.read(path, purpose, expected)
	if err != nil {
		return err
	}
	opt := backup.OpenUpdateSetOptions{RequestID: p.t.ID, InstanceID: p.t.Instance, ServerVersion: p.t.Version,
		From: p.dir, Installation: p.installation, Clock: p.clk, Expected: set}
	if backup.OpenUpdateSet(ctx, opt) != nil || backup.RehearseUpdateSet(ctx, opt) != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errSetArchive
	}
	return ctx.Err()
}

// record accepts only the result of CreateUpdateSet. A retry after an unknown
// outcome must find exactly the same evidence and repeat the offline checks.
// Never replace a conflicting receipt, even if a file appeared during staging.
func (p updateSetProof) record(ctx context.Context, set backup.UpdateSet) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.t.Action != actionBackup || !p.valid() {
		return errSetReceipt
	}
	r := updateSetReceipt{Format: updateSetFormat, KeyVersion: p.installation.CurrentVersion(),
		RequestID: p.t.ID, InstanceID: p.t.Instance, ServerVersion: p.t.Version, Set: set}
	if !p.matches(r) {
		return errSetReceipt
	}
	body, err := json.Marshal(r)
	if err != nil || len(body) > maxSetFile-sha256.Size {
		return errSetReceipt
	}
	final := filepath.Join(p.dir, updateSetReceiptFile)
	if _, err := os.Lstat(final); err == nil {
		if err := p.checkFile(ctx, final, updateSetReceiptPurpose, body); err != nil {
			return err
		}
		if syncDir(p.dir) != nil {
			return errSetReceipt
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return errSetReceipt
	}
	stage, err := os.MkdirTemp(p.dir, ".update-set-")
	if err != nil {
		return errSetReceipt
	}
	defer func() {
		if os.RemoveAll(stage) != nil && result == nil {
			result = errSetReceipt
		}
	}()
	write := func(path, purpose string) error {
		tag, err := p.installation.MAC(purpose, body)
		if err != nil || writeReceipt(stage, path, append(body, tag...)) != nil {
			return errSetReceipt
		}
		return nil
	}
	draft := filepath.Join(stage, "draft")
	if err := write(draft, updateSetDraftPurpose); err != nil {
		return err
	}
	if err := p.checkFile(ctx, draft, updateSetDraftPurpose, body); err != nil {
		return err
	}
	ready := filepath.Join(stage, "ready")
	if err := write(ready, updateSetReceiptPurpose); err != nil {
		return err
	}
	if _, err := p.read(ready, updateSetReceiptPurpose, body); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if os.Link(ready, final) != nil || syncDir(p.dir) != nil {
		return errSetReceipt
	}
	_, err = p.read(final, updateSetReceiptPurpose, body)
	return err
}
