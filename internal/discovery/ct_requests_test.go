package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestDiscoveryCTFallbackRequiresProviderTimeout(t *testing.T) {
	p := ctPlan{watch: CTWatch{CTWatchInput: CTWatchInput{SourceID: "main", FallbackSourceID: "other"}}, source: CTSource{ID: "main"}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	timeout := ctTransportFailure(ctx, context.DeadlineExceeded, "read failed", nil)
	if p.fallbackReason(timeout) != "timeout" {
		t.Fatal("provider timeout ignored")
	}
	cancel()
	if p.fallbackReason(ctTransportFailure(ctx, context.DeadlineExceeded, "read failed", nil)) != "" ||
		p.fallbackReason(ctTransportFailure(t.Context(), errors.New("interrupted"), "read failed", nil)) != "" {
		t.Fatal("local cancellation or ambiguous interruption selected a fallback")
	}
	p.source.ID = "other"
	if p.fallbackReason(timeout) != "" {
		t.Fatal("fallback picked another source")
	}
}

func TestDiscoveryCTSearchBounds(t *testing.T) {
	t.Run("entry limit", func(t *testing.T) {
		var raw strings.Builder
		raw.WriteByte('[')
		for i := 1; i <= ctMaxEntries+1; i++ {
			if i != 1 {
				raw.WriteByte(',')
			}
			fmt.Fprintf(&raw, `{"id":%d}`, i)
		}
		raw.WriteByte(']')
		page := parseCTPage(t, raw.String())
		if !page.Partial || len(page.IDs) != ctMaxEntries || page.IDs[0] != 2 || page.IDs[len(page.IDs)-1] != int64(ctMaxEntries+1) {
			t.Fatalf("entry limit did not retain the newest IDs: %d entries with partial=%v", len(page.IDs), page.Partial)
		}
	})
	t.Run("byte limit", func(t *testing.T) {
		raw := `[{"id":7},{"id":8,"name_value":"` + strings.Repeat("x", ctSearchLimit) + `"}]`
		page := parseCTPage(t, raw)
		if !page.Partial || len(page.IDs) != 1 || page.IDs[0] != 7 {
			t.Fatalf("byte limit discarded a complete entry: %+v", page)
		}
	})
	t.Run("malformed below limit", func(t *testing.T) {
		if _, err := ctSearchResult([]byte(`[{"id":7},`)); err == nil {
			t.Fatal("an incomplete response below the byte limit must fail")
		}
	})
}

func parseCTPage(t *testing.T, raw string) ctSearchPage {
	t.Helper()
	got, err := ctSearchResult([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var page ctSearchPage
	if err := json.Unmarshal([]byte(got.searchResult), &page); err != nil {
		t.Fatal(err)
	}
	return page
}
