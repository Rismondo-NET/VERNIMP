package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// copyReceipt tells the next start of the service when the installation was
// last exported. The export runs while the service is stopped and must not
// change a database, so it leaves the time beside the stop records. It says
// that a complete copy was made and checked, not that the copy still exists.
type copyReceipt struct {
	Storage, Stop [32]byte
	Copied        time.Time
}

const (
	copyReceiptPurpose = "supervised tenant copy v1"
	copyReceiptName    = "copy.json"
	copyReceiptStage   = ".copy.pending"
)

func writeCopyReceipt(ctx context.Context, dir string, key *vault.Vault, v copyReceipt) error {
	file, err := openProgress(dir, key)
	if err != nil {
		return err
	}
	v.Copied = v.Copied.UTC().Truncate(time.Millisecond)
	body, err := json.Marshal(v)
	if err != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	tag, err := key.MAC(copyReceiptPurpose, body)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size {
		return tenancy.ErrUnavailable
	}
	root, err := file.root()
	if err != nil {
		return err
	}
	f, err := root.OpenFile(copyReceiptStage, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err == nil {
		_, err = f.Write(append(body, tag...))
		err = errors.Join(err, f.Sync(), f.Close())
	}
	if err == nil {
		err = root.Rename(copyReceiptStage, copyReceiptName)
	}
	synced := err == nil && syncStopDirectory(root)
	if root.Close() != nil || !synced {
		return tenancy.ErrUnavailable
	}
	return nil
}

// readCopyReceipt returns found=false when no export was recorded. A receipt
// of another installation, or a changed one, is an error.
func (p *progressFile) readCopyReceipt(storage [32]byte) (at time.Time, found bool, err error) {
	root, err := p.root()
	if err != nil {
		return at, false, err
	}
	defer func() {
		if root.Close() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	info, err := root.Lstat(copyReceiptName)
	if errors.Is(err, os.ErrNotExist) {
		return at, false, nil
	}
	if err != nil || !stopFileMode(info.Mode(), runtime.GOOS == "windows") || info.Size() <= sha256.Size || info.Size() > 4<<10 {
		return at, true, tenancy.ErrUnavailable
	}
	f, err := root.Open(copyReceiptName)
	if err != nil {
		return at, true, tenancy.ErrUnavailable
	}
	opened, statErr := f.Stat()
	raw, readErr := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if errors.Join(statErr, readErr, f.Close()) != nil || !os.SameFile(info, opened) || int64(len(raw)) != info.Size() {
		return at, true, tenancy.ErrUnavailable
	}
	body := raw[:len(raw)-sha256.Size]
	tag, err := p.key.MAC(copyReceiptPurpose, body)
	defer clear(tag)
	var v copyReceipt
	if err != nil || !hmac.Equal(tag, raw[len(body):]) || json.Unmarshal(body, &v) != nil {
		return at, true, tenancy.ErrUnavailable
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canonical, body) || v.Storage != storage || v.Copied.IsZero() {
		return at, true, tenancy.ErrUnavailable
	}
	return v.Copied, true, nil
}
