package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type compactFixture struct {
	dir          string
	v            *vault.Vault
	w            FlipWitness
	main, anchor [32]byte
}

func confirmedCompact(t *testing.T) compactFixture {
	t.Helper()
	dir, v, w, _ := abortFixture(t)
	if err := WriteFlipConfirmation(t.Context(), dir, v, w); err != nil {
		t.Fatal(err)
	}
	return compactFixture{dir, v, w, sha256.Sum256([]byte("invented closed main")), sha256.Sum256([]byte("invented F anchor"))}
}

func (f compactFixture) reserve(ctx context.Context) error {
	return WriteCompactReservation(ctx, f.dir, f.v, f.w)
}

func (f compactFixture) reserved(ctx context.Context) error {
	return CheckCompactReservation(ctx, f.dir, f.v, f.w)
}

func (f compactFixture) finish(ctx context.Context) error {
	return WriteCompactReceipt(ctx, f.dir, f.v, f.w, f.main, f.anchor)
}

func (f compactFixture) finished(ctx context.Context) error {
	return CheckCompactReceipt(ctx, f.dir, f.v, f.w, f.main, f.anchor)
}

func (f compactFixture) reject(t *testing.T, ctx context.Context) {
	t.Helper()
	r, c := errCompactReservation, errCompactReceipt
	if ctx != nil && ctx.Err() != nil {
		r, c = ctx.Err(), ctx.Err()
	}
	if f.reserved(ctx) != r || f.reserve(ctx) != r || f.finished(ctx) != c || f.finish(ctx) != c {
		t.Fatal("unconfirmed coordinator chain accepted or unexpected error")
	}
}

// Reconstruct each complete file independently of the product encoders.
func (f compactFixture) want(t *testing.T) ([]byte, []byte) {
	t.Helper()
	confirmation := confirmationWant(t, f.v, reservationWant(t, f.dir, f.v, f.w), f.w)
	body, err := json.Marshal(struct {
		Format             string
		KeyVersion         uint32
		ConfirmationSHA256 [32]byte
	}{"offline-split-compact-reservation-v1", f.v.CurrentVersion(), sha256.Sum256(confirmation)})
	if err != nil {
		t.Fatal(err)
	}
	r := signedIntent(t, f.v, "offline combined to split coordinator compact reservation v1", body)
	body, err = json.Marshal(struct {
		Format                                      string
		KeyVersion                                  uint32
		ReservationSHA256, MainSHA256, AnchorSHA256 [32]byte
	}{"offline-split-compact-receipt-v1", f.v.CurrentVersion(), sha256.Sum256(r), f.main, f.anchor})
	if err != nil {
		t.Fatal(err)
	}
	return r, signedIntent(t, f.v, "offline combined to split coordinator compact receipt v1", body)
}

func TestCompactRoundTrip(t *testing.T) {
	ctx, f := t.Context(), confirmedCompact(t)
	if f.reserved(ctx) != errCompactReservation || f.finished(ctx) != errCompactReceipt || f.finish(ctx) != errCompactReceipt {
		t.Fatal("confirmation alone admitted compaction evidence")
	}
	checkIntentFiles(t, f.dir, flipConfirmationFile, flipReservationFile)
	if err := f.reserve(ctx); err != nil {
		t.Fatal(err)
	}
	if f.reserved(ctx) != nil || f.reserve(ctx) != errCompactReservation || f.finished(ctx) != errCompactReceipt {
		t.Fatal("unknown outcome permitted replay or counted as completion")
	}
	checkIntentFiles(t, f.dir, compactReservationFile, flipConfirmationFile, flipReservationFile)
	if err := f.finish(ctx); err != nil {
		t.Fatal(err)
	}
	r, c := f.want(t)
	for name, want := range map[string][]byte{"migration.compact-reserved": r, "migration.compact-receipt": c} {
		path := filepath.Join(f.dir, name)
		before, err := os.Lstat(path)
		if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
			t.Fatal("wrong compaction domain or encoding")
		}
		if f.reserved(ctx) != nil || f.finished(ctx) != nil || f.reserve(ctx) != errCompactReservation || f.finish(ctx) != errCompactReceipt ||
			CheckFlipConfirmation(ctx, f.dir, f.v, f.w) != nil || CheckFlipReservation(ctx, f.dir, f.v, f.w) != nil {
			t.Fatal("completed chain not inspectable or allowed replay")
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
			t.Fatal("compaction evidence changed on re-entry")
		}
	}
	checkIntentFiles(t, f.dir, compactReceiptFile, compactReservationFile, flipConfirmationFile, flipReservationFile)
}

func TestCompactBindings(t *testing.T) {
	ctx, f := t.Context(), confirmedCompact(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zero := intentVault(t, 3)
	zero.Zero()
	other := f
	other.w.CellInventoryMAC[0] ^= 1
	bad := f
	bad.w.FlipHead.Rows--
	for stage := range 3 {
		f.reject(t, nil)
		f.reject(t, cancelled)
		other.reject(t, ctx)
		bad.reject(t, ctx)
		for _, v := range []*vault.Vault{nil, zero, intentVault(t, 3), intentVault(t, 4)} {
			wrong := f
			wrong.v = v
			wrong.reject(t, ctx)
		}
		wrong := f
		wrong.dir += string(os.PathSeparator) + "."
		wrong.reject(t, ctx)
		switch stage {
		case 0:
			if err := f.reserve(ctx); err != nil {
				t.Fatal(err)
			}
		case 1:
			for _, pair := range [][2][32]byte{{{}, f.anchor}, {f.main, {}}, {f.main, f.main}} {
				wrong := f
				wrong.main, wrong.anchor = pair[0], pair[1]
				if wrong.finish(ctx) != errCompactReceipt || wrong.finished(ctx) != errCompactReceipt {
					t.Fatal("invalid physical pair accepted")
				}
			}
			if err := f.finish(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, pair := range [][2][32]byte{{f.anchor, f.main}, {{1}, f.anchor}, {f.main, {2}}} {
		wrong := f
		wrong.main, wrong.anchor = pair[0], pair[1]
		if wrong.finished(ctx) != errCompactReceipt || wrong.finish(ctx) != errCompactReceipt || f.finished(ctx) != nil {
			t.Fatal("hash substitution or replacement accepted")
		}
	}
	moved := f
	moved.dir = reservationDir(t)
	for _, name := range []string{flipReservationFile, flipConfirmationFile, compactReservationFile, compactReceiptFile} {
		if err := os.Link(filepath.Join(f.dir, name), filepath.Join(moved.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	moved.reject(t, ctx)
}

func TestCompactRequiresForward(t *testing.T) {
	ctx := t.Context()
	dir, v, w, x := abortFixture(t)
	f := compactFixture{dir, v, w, [32]byte{1}, [32]byte{2}}
	f.reject(t, ctx)
	if err := WriteAbortExpectation(ctx, dir, v, w, x, w.FlipMS); err != nil {
		t.Fatal(err)
	}
	f.reject(t, ctx)
	checkIntentFiles(t, dir, abortExpectationFile, flipReservationFile)
	for _, name := range []string{abortExpectationFile, abortExpectationPending, decisionPending, flipConfirmationPending, flipReservationPending} {
		t.Run(name, func(t *testing.T) {
			f := confirmedCompact(t)
			if f.reserve(ctx) != nil || f.finish(ctx) != nil {
				t.Fatal("missing synthetic chain")
			}
			var raw []byte
			if name == abortExpectationFile {
				raw = abortWant(t, f.v, reservationWant(t, f.dir, f.v, f.w), x, f.w.FlipMS)
			}
			if err := os.WriteFile(filepath.Join(f.dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
			f.reject(t, ctx)
		})
	}
}
