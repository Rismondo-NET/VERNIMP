package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type activationFixture struct {
	publishFixture
	head audit.Head
	mac  [32]byte
	ms   int64
}

func proposedActivation(t *testing.T) activationFixture {
	t.Helper()
	f := readyPublish(t)
	return activationFixture{f, audit.Head{Seq: 3, Rows: 3, Hash: strings.Repeat("8", 64)},
		sha256.Sum256([]byte("invented active inventory commitment")), f.w.FlipMS + 1}
}

func publishedActivation(t *testing.T) activationFixture {
	t.Helper()
	f := proposedActivation(t)
	if f.claim(t.Context()) != nil || f.record(t.Context()) != nil {
		t.Fatal("missing synthetic Q publication")
	}
	return f
}

func (f activationFixture) write(ctx context.Context) error {
	return WriteActivationExpectation(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor, f.head, f.mac, f.ms)
}

func (f activationFixture) check(ctx context.Context) error {
	return CheckActivationExpectation(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor, f.head, f.mac, f.ms)
}

func (f activationFixture) rejectActivation(t *testing.T, ctx context.Context) {
	t.Helper()
	want := errActivationExpectation
	if ctx != nil && ctx.Err() != nil {
		want = ctx.Err()
	}
	if f.check(ctx) != want || f.write(ctx) != want {
		t.Fatal("activation expectation accepted or unexpected error")
	}
}

func (f activationFixture) expectedBytes(t *testing.T, receipt []byte) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Format               string
		KeyVersion           uint32
		PublishReceiptSHA256 [32]byte
		Active               audit.Head
		ActiveMAC            [32]byte
		ActiveMS             int64
	}{"offline-split-activation-expectation-v1", f.v.CurrentVersion(), sha256.Sum256(receipt), f.head, f.mac, f.ms})
	if err != nil {
		t.Fatal(err)
	}
	return signedIntent(t, f.v, "offline combined to split coordinator activation expectation v1", body)
}

func TestActivationExpectationRoundTrip(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"at F", "later", "after deadline"} {
		t.Run(when, func(t *testing.T) {
			ctx, f := t.Context(), proposedActivation(t)
			switch when {
			case "at F":
				f.ms = f.w.FlipMS
			case "after deadline":
				f.ms = f.w.Ref.Plan.DeadlineMS + 1
			}
			f.rejectActivation(t, ctx)
			if err := f.claim(ctx); err != nil {
				t.Fatal(err)
			}
			f.rejectActivation(t, ctx)
			if f.record(ctx) != nil || f.check(ctx) != errActivationExpectation {
				t.Fatal("Q publication not distinct from A expectation")
			}
			if err := f.write(ctx); err != nil {
				t.Fatal(err)
			}
			_, receipt := f.publishWant(t)
			want := f.expectedBytes(t, receipt)
			path := filepath.Join(f.dir, "migration.activation-expected")
			before, err := os.Lstat(path)
			if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize || !bytes.Equal(want, preparedBytes(t, f.dir, activationExpectationFile)) {
				t.Fatal("unexpected activation expectation encoding, domain or predecessor")
			}
			for range 2 {
				if f.check(ctx) != nil || f.write(ctx) != errActivationExpectation || f.recorded(ctx) != nil || f.record(ctx) != errPublishReceipt || f.finished(ctx) != nil {
					t.Fatal("unreadable chain or repeat acquisition")
				}
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) ||
				!bytes.Equal(want, preparedBytes(t, f.dir, activationExpectationFile)) || !bytes.Equal(receipt, preparedBytes(t, f.dir, publishReceiptFile)) {
				t.Fatal("activation or publication record changed")
			}
			checkIntentFiles(t, f.dir, activationExpectationFile, compactReceiptFile, compactReservationFile, flipConfirmationFile, publishReceiptFile, publishReservationFile, flipReservationFile)
		})
	}
}

func TestActivationExpectationInvalidTarget(t *testing.T) {
	ctx, f := t.Context(), publishedActivation(t)
	var invalid []activationFixture
	for _, seq := range []int64{0, 2, 4, f.w.FlipHead.Seq + 1} {
		other := f
		other.head.Seq, other.head.Rows = seq, int(seq)
		invalid = append(invalid, other)
	}
	p := f.w.Ref.Prepared
	for _, hash := range []string{"", audit.GenesisHash, strings.Repeat("A", 64), p.PlatformHead.Hash, f.w.FlipHead.Hash,
		p.CombinedHead.Hash, p.Intent.ChainHead.Hash, f.w.Ref.Plan.H0.Hash} {
		other := f
		other.head.Hash = hash
		invalid = append(invalid, other)
	}
	for _, mac := range [][32]byte{{}, f.w.PlatformInventoryMAC, f.w.CellInventoryMAC, f.w.CellUsersMAC, f.w.CellReferencesMAC,
		f.w.CombinedProjectionMAC, f.main, f.anchor, f.qMain, f.qAnchor} {
		other := f
		other.mac = mac
		invalid = append(invalid, other)
	}
	rows, early := f, f
	rows.head.Rows--
	early.ms = f.w.FlipMS - 1
	invalid = append(invalid, rows, early)
	_, receipt := f.publishWant(t)
	for i, other := range invalid {
		other.rejectActivation(t, ctx)
		// Even a correctly signed, exactly matching impossible target must fail.
		path := filepath.Join(f.dir, activationExpectationFile)
		if err := os.WriteFile(path, other.expectedBytes(t, receipt), 0600); err != nil {
			t.Fatal(err)
		}
		if other.check(ctx) != errActivationExpectation {
			t.Fatalf("accepted signed invalid target %d", i)
		}
		if err := os.Rename(path, filepath.Join(f.dir, "saved-invalid-"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
}

func TestActivationExpectationBindings(t *testing.T) {
	ctx, f := t.Context(), publishedActivation(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zero := intentVault(t, 3)
	zero.Zero()
	for _, written := range []bool{false, true} {
		if written {
			if err := f.write(ctx); err != nil {
				t.Fatal(err)
			}
		}
		f.rejectActivation(t, nil)
		f.rejectActivation(t, cancelled)
		for _, v := range []*vault.Vault{nil, zero, intentVault(t, 3), intentVault(t, 4)} {
			other := f
			other.v = v
			other.rejectActivation(t, ctx)
		}
		for _, change := range []func(*activationFixture){
			func(g *activationFixture) { g.dir += string(os.PathSeparator) + "." },
			func(g *activationFixture) { g.w.Ref.PlatformPathSHA256[0] ^= 1 },
			func(g *activationFixture) { g.w.Ref.StagedPathSHA256[0] ^= 1 },
			func(g *activationFixture) { g.w.CellInventoryMAC[0] ^= 1 },
			func(g *activationFixture) { g.w.PlatformInventoryMAC[0] ^= 1 },
			func(g *activationFixture) { g.w.FlipMS-- },
			func(g *activationFixture) { g.main[0] ^= 1 },
			func(g *activationFixture) { g.anchor[0] ^= 1 },
			func(g *activationFixture) { g.qMain[0] ^= 1 },
			func(g *activationFixture) { g.qAnchor[0] ^= 1 },
			func(g *activationFixture) { g.qMain, g.qAnchor = g.qAnchor, g.qMain },
		} {
			other := f
			change(&other)
			other.rejectActivation(t, ctx)
		}
	}
	otherHead, otherMAC, otherTime := f, f, f
	otherHead.head.Hash = strings.Repeat("9", 64)
	otherMAC.mac[0] ^= 1
	otherTime.ms++
	for _, other := range []activationFixture{otherHead, otherMAC, otherTime} {
		other.rejectActivation(t, ctx)
	}
	if f.check(ctx) != nil {
		t.Fatal("original activation expectation disturbed")
	}
}
