package updates_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/releaseproof"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestVerifyRequiresRecoveryAuthorizationAndMatchingGeneration(t *testing.T) {
	t.Parallel()
	r := releaseproof.NewRotations(t)
	trust, err := r.Pins.Trust()
	if err != nil {
		t.Fatal(err)
	}
	id := updates.ReleaseIdentity{Version: "2.0.0", Commit: strings.Repeat("a", 40), Archive: strings.Repeat("b", 64), Size: 100}
	manifest := strings.Repeat("c", 64)
	proof := r.Sign(t, id, manifest, r.WrongSigner)
	if err := trust.Verify(id, manifest, proof); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("verified a rotation signed by the initial publisher: %v", err)
	}
	proof = r.Sign(t, id, manifest, r.Active)
	if err := trust.Verify(id, manifest, proof); err != nil {
		t.Fatalf("valid recovery rotation failed: %v", err)
	}
	trust, err = trust.WithRotation(r.Active)
	if err != nil {
		t.Fatal(err)
	}
	for _, rotation := range []*updates.Rotation{r.Previous, r.Future} {
		proof := r.Sign(t, id, manifest, rotation)
		proof.Rotation = nil
		if err := trust.Verify(id, manifest, proof); !errors.Is(err, updates.ErrSignature) {
			t.Fatalf("verified generation %d under policy %d: %v", proof.Generation, trust.Generation(), err)
		}
	}
}
