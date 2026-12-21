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

type completionFixture struct {
	activationFixture
	completed    audit.Head
	completedMS  int64
	completedMAC [32]byte
}

func proposedCompletion(t *testing.T) completionFixture {
	t.Helper()
	a := publishedActivation(t)
	return completionFixture{a, audit.Head{Seq: 11, Rows: 11, Hash: strings.Repeat("9", 64)}, a.ms + 2,
		sha256.Sum256([]byte("invented completed inventory commitment"))}
}

func readyCompletion(t *testing.T) completionFixture {
	t.Helper()
	f := proposedCompletion(t)
	if err := f.write(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f completionFixture) writeCompletion(ctx context.Context) error {
	return WriteCompletionExpectation(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor, f.head, f.mac, f.ms, f.completed, f.completedMS, f.completedMAC)
}

func (f completionFixture) checkCompletion(ctx context.Context) error {
	return CheckCompletionExpectation(ctx, f.dir, f.v, f.w, f.main, f.anchor, f.qMain, f.qAnchor, f.head, f.mac, f.ms, f.completed, f.completedMS, f.completedMAC)
}

func (f completionFixture) rejectCompletion(t *testing.T, ctx context.Context) {
	t.Helper()
	want := errCompletionExpectation
	if ctx != nil && ctx.Err() != nil {
		want = ctx.Err()
	}
	if f.checkCompletion(ctx) != want || f.writeCompletion(ctx) != want {
		t.Fatal("accepted unconfirmed completion or unexpected error")
	}
}

func (f completionFixture) completionBytes(t *testing.T, activation []byte) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Format                      string
		KeyVersion                  uint32
		ActivationExpectationSHA256 [32]byte
		Completed                   audit.Head
		CompletedMS                 int64
		CompletedMAC                [32]byte
	}{"offline-split-completion-expectation-v2", f.v.CurrentVersion(), sha256.Sum256(activation), f.completed, f.completedMS, f.completedMAC})
	if err != nil {
		t.Fatal(err)
	}
	return signedIntent(t, f.v, "offline combined to split coordinator completion expectation v2", body)
}

func TestCompletionExpectationRoundTrip(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"at A", "later", "after deadline"} {
		t.Run(when, func(t *testing.T) {
			ctx, f := t.Context(), proposedCompletion(t)
			switch when {
			case "at A":
				f.completedMS = f.ms
			case "after deadline":
				f.ms = f.w.Ref.Plan.DeadlineMS + 1
				f.completedMS = f.ms + 1
			}
			f.rejectCompletion(t, ctx) // Q publication alone is insufficient.
			if f.write(ctx) != nil || f.checkCompletion(ctx) != errCompletionExpectation {
				t.Fatal("activation expectation confused with completion")
			}
			if err := f.writeCompletion(ctx); err != nil {
				t.Fatal(err)
			}
			_, receipt := f.publishWant(t)
			activation := f.expectedBytes(t, receipt)
			want := f.completionBytes(t, activation)
			path := filepath.Join(f.dir, "migration.completion-expected")
			before, err := os.Lstat(path)
			if err != nil || !before.Mode().IsRegular() || !privateEvidenceEntry(before) || before.Size() > maxEvidenceSize ||
				!bytes.Equal(want, preparedBytes(t, f.dir, completionExpectationFile)) {
				t.Fatal("unexpected completion encoding, domain or predecessor")
			}
			for range 2 {
				if f.checkCompletion(ctx) != nil || f.writeCompletion(ctx) != errCompletionExpectation ||
					f.check(ctx) != nil || f.write(ctx) != errActivationExpectation || f.recorded(ctx) != nil {
					t.Fatal("unreadable predecessor or repeat acquisition")
				}
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) ||
				!bytes.Equal(want, preparedBytes(t, f.dir, completionExpectationFile)) || !bytes.Equal(activation, preparedBytes(t, f.dir, activationExpectationFile)) {
				t.Fatal("completion or activation record changed")
			}
			checkIntentFiles(t, f.dir, activationExpectationFile, compactReceiptFile, compactReservationFile, completionExpectationFile,
				flipConfirmationFile, publishReceiptFile, publishReservationFile, flipReservationFile)
		})
	}
}

func TestCompletionExpectationInvalidTarget(t *testing.T) {
	ctx, f := t.Context(), readyCompletion(t)
	rows, early := f, f
	rows.completed.Rows--
	early.completedMS = f.ms - 1 // Equal to F, but still before A.
	invalid := []completionFixture{rows, early}
	for _, seq := range []int64{0, f.head.Seq + 1, f.w.FlipHead.Seq, f.w.FlipHead.Seq + 2} {
		other := f
		other.completed.Seq, other.completed.Rows = seq, int(seq)
		invalid = append(invalid, other)
	}
	p := f.w.Ref.Prepared
	for _, hash := range []string{"", audit.GenesisHash, strings.Repeat("A", 64), f.head.Hash, f.w.FlipHead.Hash,
		p.PlatformHead.Hash, p.CombinedHead.Hash, p.Intent.ChainHead.Hash, f.w.Ref.Plan.H0.Hash} {
		other := f
		other.completed.Hash = hash
		invalid = append(invalid, other)
	}
	for _, mac := range [][32]byte{{}, f.mac, f.main, f.anchor, f.qMain, f.qAnchor,
		f.w.CellInventoryMAC, f.w.PlatformInventoryMAC, f.w.CombinedProjectionMAC, f.w.CellUsersMAC, f.w.CellReferencesMAC} {
		other := f
		other.completedMAC = mac
		invalid = append(invalid, other)
	}
	activation := preparedBytes(t, f.dir, activationExpectationFile)
	path := filepath.Join(f.dir, completionExpectationFile)
	for i, other := range invalid {
		other.rejectCompletion(t, ctx)
		// A valid signature over the very same impossible C must not suffice.
		if err := os.WriteFile(path, other.completionBytes(t, activation), 0600); err != nil {
			t.Fatal(err)
		}
		if other.checkCompletion(ctx) != errCompletionExpectation {
			t.Fatalf("accepted signed invalid completion %d", i)
		}
		if err := os.Rename(path, filepath.Join(f.dir, "invalid-"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompletionExpectationInvalidActivation(t *testing.T) {
	// Both records authenticate and match the supplied fields. C must still
	// enforce A's own semantic checks, not just compare the digest of its file.
	for _, fault := range []string{"sequence", "time", "zero", "inventory", "file"} {
		t.Run(fault, func(t *testing.T) {
			ctx, f := t.Context(), proposedCompletion(t)
			switch fault {
			case "sequence":
				f.head.Seq, f.head.Rows = 4, 4
			case "time":
				f.ms = f.w.FlipMS - 1
			case "zero":
				f.mac = [32]byte{}
			case "inventory":
				f.mac = f.w.PlatformInventoryMAC
			case "file":
				f.mac = f.qAnchor
			}
			_, receipt := f.publishWant(t)
			activation := f.expectedBytes(t, receipt)
			if err := os.WriteFile(filepath.Join(f.dir, activationExpectationFile), activation, 0600); err != nil {
				t.Fatal(err)
			}
			f.rejectCompletion(t, ctx)
			if err := os.WriteFile(filepath.Join(f.dir, completionExpectationFile), f.completionBytes(t, activation), 0600); err != nil {
				t.Fatal(err)
			}
			f.rejectCompletion(t, ctx)
		})
	}
}

func TestCompletionExpectationBindings(t *testing.T) {
	ctx, f := t.Context(), readyCompletion(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zero := intentVault(t, 3)
	zero.Zero()
	for _, written := range []bool{false, true} {
		if written {
			if err := f.writeCompletion(ctx); err != nil {
				t.Fatal(err)
			}
		}
		f.rejectCompletion(t, nil)
		f.rejectCompletion(t, cancelled)
		for _, v := range []*vault.Vault{nil, zero, intentVault(t, 3), intentVault(t, 4)} {
			other := f
			other.v = v
			other.rejectCompletion(t, ctx)
		}
		for _, change := range []func(*completionFixture){
			func(g *completionFixture) { g.dir += string(os.PathSeparator) + "." },
			func(g *completionFixture) { g.w.Ref.OriginalPathSHA256[0] ^= 1 },
			func(g *completionFixture) { g.w.FlipHead.Hash = strings.Repeat("1", 64) },
			func(g *completionFixture) { g.w.CellInventoryMAC[0] ^= 1 },
			func(g *completionFixture) { g.main[0] ^= 1 },
			func(g *completionFixture) { g.anchor[0] ^= 1 },
			func(g *completionFixture) { g.qMain[0] ^= 1 },
			func(g *completionFixture) { g.qAnchor[0] ^= 1 },
			func(g *completionFixture) { g.head.Hash = strings.Repeat("2", 64) },
			func(g *completionFixture) { g.mac[0] ^= 1 },
			func(g *completionFixture) { g.ms++ },
		} {
			other := f
			change(&other)
			other.rejectCompletion(t, ctx)
		}
	}
	otherHead, otherTime := f, f
	otherHead.completed.Hash = strings.Repeat("3", 64)
	otherTime.completedMS++
	otherHead.rejectCompletion(t, ctx)
	otherTime.rejectCompletion(t, ctx)
	if f.checkCompletion(ctx) != nil {
		t.Fatal("original completion expectation disturbed")
	}
}
