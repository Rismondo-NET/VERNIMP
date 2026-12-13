package cause

import (
	"strings"
	"testing"
)

// Sharing can first be reported after the bind, so the sentence must not say
// that no bind was offered.
func TestSharedBindingSentenceDoesNotClaimNoBind(t *testing.T) {
	s := Sentence(Cause{Code: WorkerBindingShared}, false)
	if !strings.Contains(s, "shares its HTTP.sys certificate") || strings.Contains(s, "No bind was offered") {
		t.Fatalf("sentence: %s", s)
	}
}
