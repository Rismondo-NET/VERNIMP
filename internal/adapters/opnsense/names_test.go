package opnsense

import (
	"encoding/json"
	"testing"
)

// The words for a place are only shown, so a surprising answer never costs the
// place itself.
func TestRowNames(t *testing.T) {
	var got struct{ Rows []row }
	if err := json.Unmarshal([]byte(`{"rows":[{"uuid":"a","FromDomain":"portal.example.test"},{"uuid":"b","name":"web"},{"uuid":"c","description":7,"name":{"x":1}}]}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.Rows[0].Domain != "portal.example.test" || got.Rows[1].Name != "web" || got.Rows[2].UUID != "c" || got.Rows[2].Name != "" || got.Rows[2].Description != "" {
		t.Fatalf("rows = %+v", got.Rows)
	}
}
