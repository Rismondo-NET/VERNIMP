package dnsprovider

import (
	"slices"
	"testing"
)

func TestListOrder(t *testing.T) {
	list := []Definition{{ID: "a", DisplayName: "Zeta"}, {ID: "lab", DisplayName: "A lab server", LabOnly: true}, {ID: "b", DisplayName: "alpha"},
		{ID: "c", DisplayName: "Second", Rank: 20}, {ID: "d", DisplayName: "First", Rank: 10}, {ID: "e", DisplayName: "Beta"}}
	slices.SortFunc(list, ListOrder)
	var got []string
	for _, d := range list {
		got = append(got, d.ID)
	}
	if want := []string{"d", "c", "b", "e", "a", "lab"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}
