package httpapi

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
)

func TestPreviewCoveragePreservesOtherSelectionsInLists(t *testing.T) {
	p := deploy.Preview{
		Inventory: adapters.Inventory{Bindings: map[string][]string{
			"list":    {"first", "second", "second", "unrelated"},
			"changed": {"first"},
			"outside": {"first"},
		}},
		Plan: adapters.Plan{ObjectName: "target", Places: []adapters.Place{
			{Key: "list", Current: []string{"first", "second", "second", "unrelated"}, Replaces: "first"},
			{Key: "changed", Current: []string{"target"}},
		}},
		OtherVersionObjects: []string{"second"},
	}
	if previewCoverage(p) != nil {
		t.Fatal("adapter did not offer reference review")
	}
	p.Inventory.Review = &adapters.ReferenceReview{}
	got := previewCoverage(p)
	if !got.PartialSelectors || got.Truncated || len(got.Objects) != 2 ||
		got.Objects[0].Object != "first" || !slices.Equal(got.Objects[0].Bindings, []string{"outside"}) ||
		got.Objects[1].Object != "second" || !slices.Equal(got.Objects[1].Bindings, []string{"list"}) ||
		got.Objects[1].Report != adapters.ReportUnavailable {
		t.Fatalf("unexpected coverage %+v", got)
	}
}

func TestPreviewCoverageBoundsAndPrioritizesKnownUses(t *testing.T) {
	p := deploy.Preview{Inventory: adapters.Inventory{
		Review:    &adapters.ReferenceReview{},
		Bindings:  map[string][]string{"place": {"active"}, "service": {"z"}},
		Unmanaged: []adapters.Reference{{Object: "active", Path: "manual"}},
	}, Plan: adapters.Plan{Places: []adapters.Place{{Key: "place", Current: []string{"active"}, Replaces: "active"}}}}
	p.OtherVersionObjects = []string{"z"}
	for i := range 150 {
		p.OtherVersionObjects = append(p.OtherVersionObjects, fmt.Sprintf("unused-%03d", i))
	}
	got := previewCoverage(p)
	if !got.Truncated || len(got.Objects) != 126 || got.Objects[0].Object != "active" || got.Objects[1].Object != "z" {
		t.Fatal("unused versions crowded out observed uses")
	}
	for i := range 150 {
		p.Inventory.Bindings[fmt.Sprintf("external-%03d", i)] = []string{"active"}
	}
	got = previewCoverage(p)
	if !got.Truncated || len(got.Objects) != 1 || len(got.Objects[0].Other) != 1 || len(got.Objects[0].Bindings) != 126 {
		t.Fatal("expected one object, one unexplained reference and 126 remaining selectors")
	}
}
