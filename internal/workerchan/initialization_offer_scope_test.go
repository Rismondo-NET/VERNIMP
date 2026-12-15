package workerchan

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Under the single-use approval of a first setup, an operation its reviewed
// intent does not cover is refused when a step asks for it: terminal, and
// nothing is journaled for any poll to find.
func TestInitializationJobOffersNothingOutsideItsIntent(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{InitializeAdoptServed, InitializeFirstActivation} {
		for name, op := range iscForeignFor(mode) {
			t.Run(mode+"/"+name, func(t *testing.T) {
				w := newISCWorld(t)
				job := w.adoptJob
				if mode == InitializeFirstActivation {
					job = w.activationJob
				}
				id := job()
				err := w.offer(id, op, "initialize", 1)
				if err == nil {
					t.Fatalf("%s offered under the first setup's approval", name)
				}
				if remote.KindOf(err) != remote.Terminal {
					t.Fatalf("%s: refusal is not terminal: %v", name, err)
				}
				if n := w.journaled(id); n != 0 {
					t.Fatalf("%s: %d operations journaled", name, n)
				}
			})
		}
	}
}
