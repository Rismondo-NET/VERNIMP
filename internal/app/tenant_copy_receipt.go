package app

import (
	"bytes"
	"context"
	"encoding/json"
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
	if !file.save(copyReceiptStage, copyReceiptName, copyReceiptPurpose, body) {
		return tenancy.ErrUnavailable
	}
	return nil
}

// readCopyReceipt returns found=false when no export was recorded. A receipt
// of another installation, or a changed one, is an error.
func (p *progressFile) readCopyReceipt(storage [32]byte) (at time.Time, found bool, err error) {
	body, found, err := p.load(copyReceiptName, copyReceiptPurpose, 4<<10)
	if err != nil || !found {
		return at, found, err
	}
	var v copyReceipt
	if json.Unmarshal(body, &v) != nil {
		return at, true, tenancy.ErrUnavailable
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canonical, body) || v.Storage != storage || v.Copied.IsZero() {
		return at, true, tenancy.ErrUnavailable
	}
	return v.Copied, true, nil
}
