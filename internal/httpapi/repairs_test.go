package httpapi

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The console decides by these causes which button to show, the server which
// work belongs to the repair behind it.
func TestRepairCodesAreThoseOfTheConsole(t *testing.T) {
	js, err := os.ReadFile("../../web/static/repair.js")
	if err != nil {
		t.Fatal(err)
	}
	for kind, codes := range repairCodes() {
		m := regexp.MustCompile(`const ` + strings.ToUpper(kind) + ` = \[([^\]]*)\];`).FindStringSubmatch(string(js))
		if m == nil {
			t.Fatalf("no list for %s", kind)
		}
		var shown []string
		for _, code := range strings.Split(m[1], ",") {
			shown = append(shown, strings.Trim(code, " '"))
		}
		if !slices.Equal(shown, codes) {
			t.Errorf("%s: the console has %v, the server %v", kind, shown, codes)
		}
	}
}
