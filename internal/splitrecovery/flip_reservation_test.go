package splitrecovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func reservationDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "coordinator")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func reservationWant(t *testing.T, dir string, v *vault.Vault, w FlipWitness) []byte {
	t.Helper()
	canonical, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(struct {
		Format, WitnessFormat            string
		KeyVersion                       uint32
		CoordinatorSHA256, WitnessSHA256 [32]byte
	}{"offline-split-flip-reservation-v1", "offline-split-flip-v2", v.CurrentVersion(), sha256.Sum256([]byte(dir)), sha256.Sum256(canonical)})
	if err != nil {
		t.Fatal(err)
	}
	return signedIntent(t, v, "offline combined to split coordinator flip reservation v1", body)
}

func rejectReservation(t *testing.T, ctx context.Context, dir string, v *vault.Vault, w FlipWitness) {
	t.Helper()
	want := error(errFlipReservation)
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if CheckFlipReservation(ctx, dir, v, w) != want || WriteFlipReservation(ctx, dir, v, w) != want {
		t.Fatal("unconfirmed reservation accepted or unexpected failure")
	}
}

func TestFlipReservationRoundTrip(t *testing.T) {
	ctx, v, w := t.Context(), intentVault(t, 3), testFlip(t)
	attempt := flipAttempt(t, v, w.Ref.Prepared)
	if err := WriteFlipWitness(ctx, attempt, v, w); err != nil {
		t.Fatal(err)
	}
	verified, err := ReadFlipWitness(ctx, attempt, v, w.Ref)
	if err != nil || verified != w {
		t.Fatal("missing synthetic witness")
	}
	rejectReservation(t, ctx, attempt, v, verified)
	checkIntentFiles(t, attempt, flipFile, intentFile, preparedFile)
	dir := reservationDir(t)
	if CheckFlipReservation(ctx, dir, v, w) != errFlipReservation {
		t.Fatal("missing reservation accepted")
	}
	checkIntentFiles(t, dir)
	if err := WriteFlipReservation(ctx, dir, v, verified); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "migration.reserved")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxEvidenceSize || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal("unexpected reservation entry")
	}
	want := reservationWant(t, dir, v, w)
	if !bytes.Equal(want, preparedBytes(t, dir, flipReservationFile)) || bytes.Contains(want, []byte(dir)) ||
		bytes.Contains(want, []byte(w.Ref.Plan.AdminID)) || bytes.Contains(want, []byte(w.Ref.Plan.AttemptID)) {
		t.Fatal("unexpected reservation encoding or plaintext identifiers")
	}
	for range 2 {
		if CheckFlipReservation(ctx, dir, v, w) != nil || WriteFlipReservation(ctx, dir, v, w) != errFlipReservation {
			t.Fatal("unexpected re-entry result")
		}
	}
	for name, change := range map[string]func(*FlipWitness){
		"order":        func(x *FlipWitness) { x.Ref.OrderSHA256[0] ^= 1 },
		"archive path": func(x *FlipWitness) { x.Ref.ArchivePathSHA256[0] ^= 1 },
		"receipt":      func(x *FlipWitness) { x.Ref.ReceiptSHA256[0] ^= 1 },
		"envelope":     func(x *FlipWitness) { x.Ref.Prepared.CellEnvelopeSHA256[0] ^= 1 },
		"head":         func(x *FlipWitness) { x.FlipHead.Hash = strings.Repeat("9", 64) },
		"admitted":     func(x *FlipWitness) { x.AdmittedMS++ },
		"changed":      func(x *FlipWitness) { x.ChangedMS++ },
		"flip time":    func(x *FlipWitness) { x.FlipMS++ },
		"count":        func(x *FlipWitness) { x.RetainedCount++ },
		"boxes":        func(x *FlipWitness) { x.RetainedSHA256[0] ^= 1 },
		"graph":        func(x *FlipWitness) { x.RetainedReferencesSHA256[0] ^= 1 },
		"combined":     func(x *FlipWitness) { x.CombinedProjectionMAC[0] ^= 1 },
		"users":        func(x *FlipWitness) { x.CellUsersMAC[0] ^= 1 },
		"references":   func(x *FlipWitness) { x.CellReferencesMAC[0] ^= 1 },
		"cell v2":      func(x *FlipWitness) { x.CellInventoryMAC[0] ^= 1 },
		"platform":     func(x *FlipWitness) { x.PlatformInventoryMAC[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			other := w
			change(&other)
			if !other.valid() || !other.Ref.Prepared.validBoundaries() || other == w {
				t.Fatal("expected a distinct, structurally valid witness")
			}
			rejectReservation(t, t.Context(), dir, v, other)
		})
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(st, after) || !st.ModTime().Equal(after.ModTime()) ||
		!bytes.Equal(want, preparedBytes(t, dir, flipReservationFile)) || CheckFlipReservation(ctx, dir, v, w) != nil {
		t.Fatal("reservation changed on re-entry")
	}
	checkIntentFiles(t, dir, flipReservationFile)
}

func TestFlipReservationInvalidWitness(t *testing.T) {
	v := intentVault(t, 1)
	for name, change := range map[string]func(*FlipWitness){
		"empty":      func(w *FlipWitness) { *w = FlipWitness{} },
		"v1":         func(w *FlipWitness) { w.CellInventoryMAC = [32]byte{} },
		"reused MAC": func(w *FlipWitness) { w.CellInventoryMAC = w.CellUsersMAC },
		"deadline":   func(w *FlipWitness) { w.FlipMS = w.Ref.Plan.DeadlineMS },
		"plan":       func(w *FlipWitness) { w.Ref.Plan.TenantName += " II" },
		"B rows":     func(w *FlipWitness) { w.Ref.Prepared.CombinedHead.Rows-- },
		"B and F": func(w *FlipWitness) {
			w.Ref.Prepared.CombinedHead.Rows++
			w.Ref.Prepared.CombinedHead.Seq++
			w.FlipHead.Rows++
			w.FlipHead.Seq++
		},
		"Q":      func(w *FlipWitness) { w.Ref.Prepared.PlatformHead.Rows++; w.Ref.Prepared.PlatformHead.Seq++ },
		"Q as B": func(w *FlipWitness) { w.Ref.Prepared.CombinedHead.Hash = w.Ref.Prepared.PlatformHead.Hash },
		"H as Q": func(w *FlipWitness) { w.Ref.Prepared.PlatformHead.Hash = w.Ref.Prepared.Intent.ChainHead.Hash },
	} {
		t.Run(name, func(t *testing.T) {
			dir, w := reservationDir(t), testFlip(t)
			change(&w)
			rejectReservation(t, t.Context(), dir, v, w)
			checkIntentFiles(t, dir)
			// Matching, correctly signed bytes cannot establish an impossible state.
			if err := os.WriteFile(filepath.Join(dir, flipReservationFile), reservationWant(t, dir, v, w), 0600); err != nil {
				t.Fatal(err)
			}
			rejectReservation(t, t.Context(), dir, v, w)
		})
	}
}

func TestFlipReservationVaultAndLocation(t *testing.T) {
	ctx, dir, w := t.Context(), reservationDir(t), testFlip(t)
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	newVault := func(version uint32) *vault.Vault {
		v, err := vault.New(version, key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(v.Zero)
		return v
	}
	v := newVault(1)
	zeroed := intentVault(t, 1)
	zeroed.Zero()
	for _, bad := range []*vault.Vault{nil, newVault(0), zeroed} {
		rejectReservation(t, ctx, dir, bad, w)
	}
	sep := string(filepath.Separator)
	for _, path := range []string{"", ".", "coordinator", dir + sep, dir + sep + ".", dir + sep + ".." + sep + "coordinator",
		dir + "\x00", filepath.Join(dir, "missing"), filepath.VolumeName(dir) + sep} {
		rejectReservation(t, ctx, path, v, w)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	rejectReservation(t, cancelled, dir, v, w)
	checkIntentFiles(t, dir)
	if err := WriteFlipReservation(ctx, dir, v, w); err != nil {
		t.Fatal(err)
	}
	if CheckFlipReservation(ctx, dir, newVault(1), w) != nil {
		t.Fatal("fresh equivalent vault rejected")
	}
	rejectReservation(t, cancelled, dir, v, w)
	for _, bad := range []*vault.Vault{nil, newVault(0), zeroed, newVault(2), intentVault(t, 1)} {
		rejectReservation(t, ctx, dir, bad, w)
	}
	other := reservationDir(t)
	path := filepath.Join(dir, flipReservationFile)
	if err := os.Link(path, filepath.Join(other, flipReservationFile)); err != nil {
		t.Fatal(err)
	}
	rejectReservation(t, ctx, other, v, w)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		rejectReservation(t, ctx, dir, v, w)
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
		rejectReservation(t, ctx, dir, v, w)
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if CheckFlipReservation(ctx, dir, v, w) != nil {
		t.Fatal("original location no longer verifiable")
	}
}
