package app

import (
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
)

// The coordinator retains both originals across the offline effect.
func testCompactOriginal(t *testing.T, a splitBackupAttempt, dir string, w splitrecovery.FlipWitness, anchor *splitAnchorPin) splitClosedSource {
	t.Helper()
	ctx := t.Context()
	original, err := os.Lstat(a.path)
	if err != nil || !original.Mode().IsRegular() || original.Size() == 0 {
		t.Fatal("missing original")
	}
	refuse := func(pin *splitAnchorPin, witness splitrecovery.FlipWitness) {
		t.Helper()
		if got, err := a.compactOriginal(ctx, dir, witness, original, pin); err == nil || got != (splitClosedSource{}) {
			t.Fatal("unconfirmed compaction")
		}
	}
	changed := *anchor
	changed.raw = append([]byte(nil), anchor.raw...)
	changed.raw[0] ^= 1
	refuse(&changed, w)
	wrongWitness := w
	wrongWitness.PlatformInventoryMAC[0] ^= 1
	refuse(anchor, wrongWitness)
	if splitrecovery.CheckCompactReservation(ctx, dir, a.keys.Vault, w) == nil {
		t.Fatal("invalid evidence consumed the reservation")
	}
	source, err := a.compactOriginal(ctx, dir, w, original, anchor)
	splitCheck(t, err)
	after := source.pair
	if !source.matches(a.path) || !os.SameFile(original, source.main) || source.anchor != anchor {
		t.Fatal("compaction changed the original identity")
	}
	refuse(anchor, w)
	if !source.matches(a.path) {
		t.Fatal("repeat attempt changed the compacted files")
	}
	for index := range after {
		wrong := after
		wrong[index][0] ^= 1
		if splitrecovery.CheckCompactReceipt(ctx, dir, a.keys.Vault, w, wrong[0], wrong[1]) == nil {
			t.Fatal("changed compact pair accepted")
		}
	}
	return source
}
