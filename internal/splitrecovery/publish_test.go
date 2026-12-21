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

type publishFixture struct {
	compactFixture
	qMain, qAnchor [32]byte
}

func readyPublish(t *testing.T) publishFixture {
	t.Helper()
	f := confirmedCompact(t)
	if f.reserve(t.Context()) != nil || f.finish(t.Context()) != nil {
		t.Fatal("missing synthetic compact receipt")
	}
	return publishFixture{f, sha256.Sum256([]byte("invented staged Q")), sha256.Sum256([]byte("invented Q anchor"))}
}

func (f publishFixture) claim(ctx context.Context) error {
	return WritePublishReservation(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor)
}

func (f publishFixture) claimed(ctx context.Context) error {
	return CheckPublishReservation(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor)
}

func (f publishFixture) record(ctx context.Context) error {
	return WritePublishReceipt(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor)
}

func (f publishFixture) recorded(ctx context.Context) error {
	return CheckPublishReceipt(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor)
}

func (f publishFixture) rejectPublish(t *testing.T, ctx context.Context) {
	t.Helper()
	r, c := errPublishReservation, errPublishReceipt
	if ctx != nil && ctx.Err() != nil {
		r, c = ctx.Err(), ctx.Err()
	}
	if f.claimed(ctx) != r || f.claim(ctx) != r || f.recorded(ctx) != c || f.record(ctx) != c {
		t.Fatal("unconfirmed publication accepted or unexpected error")
	}
}

func (f publishFixture) publishWant(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, compact := f.want(t)
	ref := f.w.Ref
	body, err := json.Marshal(struct {
		Format                                                                     string
		KeyVersion                                                                 uint32
		CompactReceiptSHA256                                                       [32]byte
		OriginalPathSHA256, StagedPathSHA256, PlatformPathSHA256                   [32]byte
		CellMainSHA256, CellAnchorSHA256, PlatformMainSHA256, PlatformAnchorSHA256 [32]byte
	}{"offline-split-publish-reservation-v1", f.v.CurrentVersion(), sha256.Sum256(compact),
		ref.OriginalPathSHA256, ref.StagedPathSHA256, ref.PlatformPathSHA256, f.main, f.anchor, f.qMain, f.qAnchor})
	if err != nil {
		t.Fatal(err)
	}
	r := signedIntent(t, f.v, "offline combined to split coordinator publish reservation v1", body)
	body, err = json.Marshal(struct {
		Format            string
		KeyVersion        uint32
		ReservationSHA256 [32]byte
	}{"offline-split-publish-receipt-v1", f.v.CurrentVersion(), sha256.Sum256(r)})
	if err != nil {
		t.Fatal(err)
	}
	return r, signedIntent(t, f.v, "offline combined to split coordinator publish receipt v1", body)
}

func TestPublishRoundTrip(t *testing.T) {
	ctx, f := t.Context(), readyPublish(t)
	if f.claimed(ctx) != errPublishReservation || f.recorded(ctx) != errPublishReceipt || f.record(ctx) != errPublishReceipt {
		t.Fatal("compaction alone counted as publication")
	}
	if err := f.claim(ctx); err != nil {
		t.Fatal(err)
	}
	if f.claimed(ctx) != nil || f.recorded(ctx) != errPublishReceipt || f.claim(ctx) != errPublishReservation {
		t.Fatal("unresolved copy allowed replay or counted as complete")
	}
	if err := f.record(ctx); err != nil {
		t.Fatal(err)
	}
	r, c := f.publishWant(t)
	for name, want := range map[string][]byte{"migration.publish-reserved": r, "migration.publish-receipt": c} {
		path := filepath.Join(f.dir, name)
		before, err := os.Lstat(path)
		if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
			t.Fatal("unexpected publication format, binding or domain")
		}
		if f.claimed(ctx) != nil || f.recorded(ctx) != nil || f.claim(ctx) != errPublishReservation || f.record(ctx) != errPublishReceipt ||
			f.finished(ctx) != nil || f.reserved(ctx) != nil || CheckFlipConfirmation(ctx, f.dir, f.v, f.w) != nil || CheckFlipReservation(ctx, f.dir, f.v, f.w) != nil {
			t.Fatal("chain unreadable or replayed")
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
			t.Fatal("publication evidence changed")
		}
	}
	checkIntentFiles(t, f.dir, compactReceiptFile, compactReservationFile, flipConfirmationFile, publishReceiptFile, publishReservationFile, flipReservationFile)
}

func TestPublishBindings(t *testing.T) {
	t.Parallel()
	ctx, f := t.Context(), readyPublish(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zero := intentVault(t, 3)
	zero.Zero()
	vaults := []*vault.Vault{nil, zero, intentVault(t, 3), intentVault(t, 4)}
	for stage := range 3 {
		f.rejectPublish(t, nil)
		f.rejectPublish(t, cancelled)
		for _, v := range vaults {
			other := f
			other.v = v
			other.rejectPublish(t, ctx)
		}
		other := f
		other.dir += string(os.PathSeparator) + "."
		other.rejectPublish(t, ctx)
		for _, change := range []func(*publishFixture){
			func(g *publishFixture) { g.w.Ref.OriginalPathSHA256[0] ^= 1 },
			func(g *publishFixture) { g.w.Ref.StagedPathSHA256[0] ^= 1 },
			func(g *publishFixture) { g.w.Ref.PlatformPathSHA256[0] ^= 1 },
			func(g *publishFixture) {
				r := &g.w.Ref
				r.StagedPathSHA256, r.PlatformPathSHA256 = r.PlatformPathSHA256, r.StagedPathSHA256
			},
			func(g *publishFixture) { g.w.PlatformInventoryMAC[0] ^= 1 },
			func(g *publishFixture) { g.w.CellInventoryMAC[0] ^= 1 },
			func(g *publishFixture) { g.w.FlipHead.Rows-- },
			func(g *publishFixture) { g.main[0] ^= 1 },
			func(g *publishFixture) { g.anchor[0] ^= 1 },
			func(g *publishFixture) { g.main, g.anchor = g.anchor, g.main },
		} {
			other := f
			change(&other)
			other.rejectPublish(t, ctx)
		}
		if stage == 0 {
			if err := f.claim(ctx); err != nil {
				t.Fatal(err)
			}
			continue
		}
		// A different destination pair cannot complete a real reservation.
		for _, pair := range [][2][32]byte{{{1}, f.qAnchor}, {f.qMain, {2}}, {f.qAnchor, f.qMain}} {
			other := f
			other.qMain, other.qAnchor = pair[0], pair[1]
			other.rejectPublish(t, ctx)
		}
		if stage == 1 {
			if err := f.record(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	moved := f
	moved.dir = reservationDir(t)
	for _, name := range []string{flipReservationFile, flipConfirmationFile, compactReservationFile, compactReceiptFile, publishReservationFile, publishReceiptFile} {
		if err := os.Link(filepath.Join(f.dir, name), filepath.Join(moved.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	moved.rejectPublish(t, ctx)
	if f.recorded(ctx) != nil {
		t.Fatal("rejected observations disturbed the original receipt")
	}
}

func TestPublishRequiresDistinctPairs(t *testing.T) {
	ctx, f := t.Context(), readyPublish(t)
	for i := range 4 {
		for j := -1; j < i; j++ {
			other := f
			fields := []*[32]byte{&other.main, &other.anchor, &other.qMain, &other.qAnchor}
			if j < 0 {
				*fields[i] = [32]byte{}
			} else {
				*fields[i] = *fields[j]
			}
			other.rejectPublish(t, ctx)
		}
	}
	checkIntentFiles(t, f.dir, compactReceiptFile, compactReservationFile, flipConfirmationFile, flipReservationFile)
}
