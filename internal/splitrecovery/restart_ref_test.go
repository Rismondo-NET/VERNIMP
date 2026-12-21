package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func restartDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "restart")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func restartBytes(t *testing.T, dir string, v *vault.Vault, ref FlipRef) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Format          string
		KeyVersion      uint32
		DirectorySHA256 [32]byte
		Ref             FlipRef
	}{"offline-split-restart-ref-v1", v.CurrentVersion(), sha256.Sum256([]byte(dir)), ref})
	if err != nil {
		t.Fatal(err)
	}
	return signedIntent(t, v, "offline combined to split independent restart reference v1", body)
}

func refuseRestart(t *testing.T, ctx context.Context, dir string, v *vault.Vault, id string) {
	t.Helper()
	want := error(errRestartRef)
	if ctx != nil && ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := ReadRestartRef(ctx, dir, v, id); err != want || got != (FlipRef{}) {
		t.Fatal("unconfirmed restart returned data or unexpected error")
	}
}

func TestRestartRefRoundTrip(t *testing.T) {
	ctx, dir, v, w := t.Context(), restartDir(t), intentVault(t, 3), testFlip(t)
	w.Ref.RedundantKeySHA256 = w.Ref.Prepared.CellEnvelopeSHA256
	ref := w.Ref
	refuseRestart(t, ctx, dir, v, installation)
	if err := WriteRestartRef(ctx, dir, v, ref); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "migration.restart-ref")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxEvidenceSize || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal("unexpected restart entry")
	}
	want := restartBytes(t, dir, v, ref)
	if !bytes.Equal(want, preparedBytes(t, dir, restartRefFile)) {
		t.Fatal("restart encoding or purpose mismatch")
	}
	got, err := ReadRestartRef(ctx, dir, v, installation)
	if err != nil || got != ref {
		t.Fatal("missing independent restart reference")
	}
	attempt := flipAttempt(t, v, ref.Prepared)
	if _, err := ReadFlipWitness(ctx, attempt, v, got); err == nil {
		t.Fatal("reference substituted for missing witness")
	}
	if err := WriteFlipWitness(ctx, attempt, v, w); err != nil {
		t.Fatal(err)
	}
	if verified, err := ReadFlipWitness(ctx, attempt, v, got); err != nil || verified != w {
		t.Fatal("reference not usable with matching witness")
	}
	coordinator := reservationDir(t)
	if err := WriteFlipReservation(ctx, coordinator, v, w); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{attempt, coordinator} {
		if WriteRestartRef(ctx, other, v, ref) != errRestartRef {
			t.Fatal("co-located restart publication")
		}
		refuseRestart(t, ctx, other, v, installation)
	}
	rejectReservation(t, ctx, dir, v, w)
	if CheckFlipReservation(ctx, coordinator, v, w) != nil {
		t.Fatal("independent restart disturbed coordinator")
	}
	other := ref
	other.ArchiveSHA256[0] ^= 1
	if WriteRestartRef(ctx, dir, v, ref) != errRestartRef || WriteRestartRef(ctx, dir, v, other) != errRestartRef {
		t.Fatal("restart slot reacquired")
	}
	checkIntentFiles(t, dir, restartRefFile)
	if after, err := os.Lstat(path); err != nil || !os.SameFile(st, after) || !st.ModTime().Equal(after.ModTime()) ||
		!bytes.Equal(want, preparedBytes(t, dir, restartRefFile)) {
		t.Fatal("restart record changed")
	}
	// Model a different, internally consistent historical record at this path.
	// Its MAC alone cannot tell us which history is current.
	if err := os.WriteFile(path, restartBytes(t, dir, v, other), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = ReadRestartRef(ctx, dir, v, installation)
	if err != nil || got != other {
		t.Fatal("unexpected alternative reference")
	}
	if mismatch, err := ReadFlipWitness(ctx, attempt, v, got); err == nil || mismatch != (FlipWitness{}) {
		t.Fatal("different authenticated reference accepted for original witness")
	}
}

func TestRestartRefInvalid(t *testing.T) {
	v, ref := intentVault(t, 1), testFlip(t).Ref
	for name, change := range map[string]func(*FlipRef){
		"empty":      func(r *FlipRef) { *r = FlipRef{} },
		"schema":     func(r *FlipRef) { r.Plan.SchemaVersion-- },
		"plan":       func(r *FlipRef) { r.Plan.DeadlineMS++ },
		"digest":     func(r *FlipRef) { r.Digest = r.Plan.ProjectionSHA256 },
		"intent":     func(r *FlipRef) { r.Prepared.Intent.TenantName += " II" },
		"identity":   func(r *FlipRef) { r.Prepared.Intent.InstallationID = cell },
		"H0":         func(r *FlipRef) { r.Plan.H0.Rows-- },
		"H":          func(r *FlipRef) { r.Prepared.Intent.ChainHead.Rows++; r.Prepared.Intent.ChainHead.Seq++ },
		"B":          func(r *FlipRef) { r.Prepared.CombinedHead.Rows++; r.Prepared.CombinedHead.Seq++ },
		"Q":          func(r *FlipRef) { r.Prepared.PlatformHead.Rows++; r.Prepared.PlatformHead.Seq++ },
		"Q as B":     func(r *FlipRef) { r.Prepared.CombinedHead.Hash = r.Prepared.PlatformHead.Hash },
		"H0 as B":    func(r *FlipRef) { r.Prepared.CombinedHead.Hash = r.Plan.H0.Hash },
		"H0 as Q":    func(r *FlipRef) { r.Prepared.PlatformHead.Hash = r.Plan.H0.Hash },
		"E":          func(r *FlipRef) { r.Prepared.CellEnvelopeSHA256 = [32]byte{} },
		"order":      func(r *FlipRef) { r.OrderSHA256 = [32]byte{} },
		"source":     func(r *FlipRef) { r.OriginalPathSHA256 = [32]byte{} },
		"stage":      func(r *FlipRef) { r.StagedPathSHA256 = [32]byte{} },
		"platform":   func(r *FlipRef) { r.PlatformPathSHA256 = [32]byte{} },
		"archive":    func(r *FlipRef) { r.ArchivePathSHA256 = [32]byte{} },
		"key path":   func(r *FlipRef) { r.RedundantKeyPathSHA256 = [32]byte{} },
		"receipt":    func(r *FlipRef) { r.ReceiptSHA256 = [32]byte{} },
		"full file":  func(r *FlipRef) { r.ArchiveSHA256 = [32]byte{} },
		"key":        func(r *FlipRef) { r.RedundantKeySHA256 = [32]byte{} },
		"same paths": func(r *FlipRef) { r.OriginalPathSHA256 = r.PlatformPathSHA256 },
		"alias E":    func(r *FlipRef) { r.OrderSHA256 = r.Prepared.CellEnvelopeSHA256 },
		"alias key":  func(r *FlipRef) { r.ReceiptSHA256 = r.RedundantKeySHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			r := ref
			change(&r)
			rejectSignedRestart(t, restartDir(t), v, r)
		})
	}
	for _, name := range []string{"", restartRefFile, restartRefPending} {
		dir, r := restartDir(t), ref
		r.PlatformPathSHA256 = sha256.Sum256([]byte(filepath.Join(dir, name)))
		rejectSignedRestart(t, dir, v, r)
	}
}

func rejectSignedRestart(t *testing.T, dir string, v *vault.Vault, ref FlipRef) {
	t.Helper()
	if WriteRestartRef(t.Context(), dir, v, ref) != errRestartRef {
		t.Fatal("published invalid reference")
	}
	checkIntentFiles(t, dir)
	if err := os.WriteFile(filepath.Join(dir, restartRefFile), restartBytes(t, dir, v, ref), 0600); err != nil {
		t.Fatal(err)
	}
	refuseRestart(t, t.Context(), dir, v, installation)
}
