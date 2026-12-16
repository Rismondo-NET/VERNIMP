package httpapi

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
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
	anchor := store.Binding{ID: "one", Kind: "list"}
	bindings := []store.Binding{anchor, {ID: "two", Kind: "changed"}}
	if previewCoverage(p, anchor, bindings) != nil {
		t.Fatal("adapter did not offer reference review")
	}
	p.Inventory.Review = &adapters.ReferenceReview{}
	got := previewCoverage(p, anchor, bindings)
	if !got.PartialSelectors || got.Truncated || len(got.Objects) != 2 ||
		got.Objects[0].Object != "first" || !slices.Equal(got.Objects[0].Bindings, []string{"outside"}) ||
		got.Objects[1].Object != "second" || !slices.Equal(got.Objects[1].Bindings, []string{"list"}) ||
		got.Objects[1].Report != adapters.ReportUnavailable {
		t.Fatalf("unexpected coverage %+v", got)
	}
	first, second := got.Objects[0].Uses, got.Objects[1].Uses
	if len(first) != 3 || first[0].State != "uncertain" || first[1].State != "replaced" || first[2].State != "unpaired" ||
		len(second) != 1 || second[0].State != "retained" || second[0].BindingID != anchor.ID || !second[0].Multiple {
		t.Fatalf("incorrect list coverage %+v", got)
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
	anchor := store.Binding{ID: "one", Kind: "place"}
	got := previewCoverage(p, anchor, []store.Binding{anchor})
	if !got.Truncated || len(got.Objects) != 125 || got.Objects[0].Object != "active" || got.Objects[1].Object != "z" {
		t.Fatal("unused versions crowded out observed uses")
	}
	for i := range 150 {
		p.Inventory.Bindings[fmt.Sprintf("external-%03d", i)] = []string{"active"}
	}
	got = previewCoverage(p, anchor, []store.Binding{anchor})
	if !got.Truncated || len(got.Objects) != 1 || len(got.Objects[0].Other) != 1 || len(got.Objects[0].Bindings) != 126 {
		t.Fatal("expected one object, one unexplained reference and 126 remaining selectors")
	}
}

func TestPreviewCoverageRequiresCurrentConnectionPairings(t *testing.T) {
	anchor := store.Binding{ID: "one", ConsumerID: "site", ConnectionProfileID: "local", CertificateID: "cert", Kind: "listener"}
	other := store.Binding{ID: "two", ConsumerID: "site", ConnectionProfileID: "local", CertificateID: "other", Kind: "entry", Params: map[string]string{"name": "A+B C"}}
	foreign := store.Binding{ID: "three", ConsumerID: "other", ConnectionProfileID: "elsewhere", Kind: "outside"}
	p := deploy.Preview{Inventory: adapters.Inventory{
		Review: &adapters.ReferenceReview{},
		Bindings: map[string][]string{
			"listener": {"new", "old"}, "entry?name=A%2BB+C": {"old"}, "outside": {"old"},
		},
	}, Plan: adapters.Plan{ObjectName: "new", Places: []adapters.Place{{Key: "listener", Current: []string{"new", "old"}}}},
		OtherVersionObjects: []string{"old"}}
	got := previewCoverage(p, anchor, []store.Binding{anchor, other, foreign})
	rows := got.Objects[0].Uses
	if len(rows) != 3 || rows[0].State != "paired" || rows[0].BindingID != other.ID || rows[1].State != "retained" ||
		rows[2].State != "unpaired" || rows[2].BindingID != "" {
		t.Fatalf("wrong ownership %+v", rows)
	}
	added := anchor
	added.ID, added.Kind = "added", "outside"
	for _, owners := range [][]store.Binding{{other}, {anchor, other, added}, {anchor, other, other}} {
		stale := previewCoverage(p, anchor, owners)
		for _, row := range stale.Objects[0].Uses {
			if row.State != "uncertain" || row.ConsumerID != "" || row.BindingID != "" {
				t.Fatalf("stale scope suggested a binding %+v", row)
			}
		}
	}
}
