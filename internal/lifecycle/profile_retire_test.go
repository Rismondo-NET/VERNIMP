package lifecycle

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A view that lists the certificates does not repeat their names in the sentence.
func TestRetirementSummaryLeavesTheListedNamesOut(t *testing.T) {
	one, several := []string{"a.example.test"}, []string{"a.example.test", "b: c.", "d", "e"}
	for want, names := range map[string][]string{"In use: a.example.test. Reissue it.": one, "In use. Reissue them.": several} {
		r := ProfileRetirement{Reason: "In use: " + someOf(names) + ". Reissue them."}
		if len(names) == 1 {
			r.Reason = "In use: a.example.test. Reissue it."
		}
		for _, n := range names {
			r.Certificates = append(r.Certificates, store.ProfileCertificate{Name: n})
		}
		if got := r.Summary(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
