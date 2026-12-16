package cause_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

func TestCTStatusSentence(t *testing.T) {
	for _, status := range []any{404, float64(404)} {
		c := cause.Cause{Code: cause.DiscoveryCTHTTP, Evidence: map[string]any{"status": status}}
		if !strings.Contains(cause.Sentence(c, false), "HTTP 404") {
			t.Error("missing provider status")
		}
	}
	for _, status := range []any{nil, 200, 600, 404.1, "404"} {
		c := cause.Cause{Code: cause.DiscoveryCTHTTP, Evidence: map[string]any{"status": status}}
		if strings.Contains(cause.Sentence(c, false), "returned HTTP ") {
			t.Error("invented provider status")
		}
	}
}
