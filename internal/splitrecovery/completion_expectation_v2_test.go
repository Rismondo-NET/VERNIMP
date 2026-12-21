package splitrecovery

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

func TestCompletionExpectationRejectsV1(t *testing.T) {
	const oldPurpose = "offline combined to split coordinator completion expectation v1"
	const newPurpose = "offline combined to split coordinator completion expectation v2"
	ctx, f := t.Context(), readyCompletion(t)
	activation := preparedBytes(t, f.dir, activationExpectationFile)
	old, err := json.Marshal(struct {
		Format                      string
		KeyVersion                  uint32
		ActivationExpectationSHA256 [32]byte
		Completed                   audit.Head
		CompletedMS                 int64
	}{"offline-split-completion-expectation-v1", f.v.CurrentVersion(), sha256.Sum256(activation), f.completed, f.completedMS})
	if err != nil {
		t.Fatal(err)
	}
	raw := f.completionBytes(t, activation)
	current := raw[:len(raw)-sha256.Size]
	path := filepath.Join(f.dir, completionExpectationFile)
	for _, tc := range []struct {
		name, purpose string
		body          []byte
	}{
		{"authentic-v1", oldPurpose, old},
		{"v1-new-domain", newPurpose, old},
		{"v2-old-domain", oldPurpose, current},
		{"missing-inventory", newPurpose, bytes.Replace(old, []byte("expectation-v1"), []byte("expectation-v2"), 1)},
		{"wrong-format", newPurpose, bytes.Replace(current, []byte("expectation-v2"), []byte("expectation-v1"), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := signedIntent(t, f.v, tc.purpose, bytes.Clone(tc.body))
			if err := os.WriteFile(path, candidate, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			f.rejectCompletion(t, ctx)
			f.refuseHistory(t, ctx)
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || !bytes.Equal(candidate, preparedBytes(t, f.dir, completionExpectationFile)) {
				t.Fatal("incompatible completion record replaced or modified")
			}
			if err := os.Rename(path, filepath.Join(f.dir, tc.name)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCompletionExpectationInventoryExchange(t *testing.T) {
	ctx, cell := t.Context(), atCellFlip(t)
	// Only the cell chain and C inventory are real synthetic observations.
	// A and the historical file digests are opaque fixture values.
	var f completionFixture
	f.dir, f.v, f.w = reservationDir(t), cell.v, cell.w
	f.main, f.anchor = sha256.Sum256([]byte("fixture F main")), sha256.Sum256([]byte("fixture F anchor"))
	f.qMain, f.qAnchor = sha256.Sum256([]byte("fixture Q main")), sha256.Sum256([]byte("fixture Q anchor"))
	f.head, f.ms, f.mac = cell.a, cell.w.FlipMS+1, sha256.Sum256([]byte("fixture A inventory"))
	projectionOK(t, WriteFlipReservation(ctx, f.dir, f.v, f.w))
	projectionOK(t, WriteFlipConfirmation(ctx, f.dir, f.v, f.w))
	projectionOK(t, f.reserve(ctx))
	projectionOK(t, f.finish(ctx))
	projectionOK(t, f.claim(ctx))
	projectionOK(t, f.record(ctx))
	projectionOK(t, f.write(ctx))

	observe := func(tx *sql.Tx) completionFixture {
		got := f
		projectionOK(t, tx.QueryRowContext(ctx, `SELECT seq,hash,ts_ms,(SELECT count(*) FROM main.audit_log)
			FROM main.audit_log ORDER BY seq DESC LIMIT 1`).Scan(&got.completed.Seq, &got.completed.Hash, &got.completedMS, &got.completed.Rows))
		got.completedMAC = cell.tag(t, tx)
		return got
	}
	at := f.ms + 1
	tx := cell.finish(t, at)
	cell.appendAt(t, tx, at, cell.event())
	writer := observe(tx)
	projectionOK(t, writer.writeCompletion(ctx))
	projectionOK(t, tx.Commit())
	fresh := observe(projectionReader(t, cell.db))
	projectionOK(t, fresh.checkCompletion(ctx))
	cellInventoryExec(t, cell.db.SQL(), `UPDATE main.access_policy SET revision=revision+1`)
	changed := observe(projectionReader(t, cell.db))
	if changed.completed != fresh.completed || changed.completedMS != fresh.completedMS || changed.completedMAC == fresh.completedMAC {
		t.Fatal("expected inventory-only drift at the same C")
	}
	changed.rejectCompletion(t, ctx)
	projectionOK(t, fresh.checkCompletion(ctx))

	// Swap in a separately authenticated v2 with only CompletedMAC changed.
	// The original observation must no longer match, even with the same A.
	path := filepath.Join(f.dir, completionExpectationFile)
	other := changed.completionBytes(t, preparedBytes(t, f.dir, activationExpectationFile))
	if err := os.Rename(path, filepath.Join(f.dir, "saved")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, other, 0600); err != nil {
		t.Fatal(err)
	}
	fresh.rejectCompletion(t, ctx)
	if changed.checkCompletion(ctx) != nil || changed.writeCompletion(ctx) != errCompletionExpectation ||
		!bytes.Equal(other, preparedBytes(t, f.dir, completionExpectationFile)) {
		t.Fatal("replacement not independently valid, replayed or modified")
	}
}
