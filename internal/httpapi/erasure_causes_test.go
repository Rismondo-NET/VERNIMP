package httpapi

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The alerts about deleted certificate keys have a title and a sentence of
// their own, in plain words; the alert's message stays as a fact.
func TestErasureAlertsHaveTheirOwnWords(t *testing.T) {
	s := &Server{}
	seen := map[string]string{}
	for _, tc := range []struct{ condition, severity string }{
		{cause.ErasureLedgerInvalid, "error"},
		{cause.ErasureWALUnconfirmed, "warning"},
		{cause.ErasuresAfterBackupUnknown, "warning"},
	} {
		a := store.Alert{ObjectType: "system", ObjectID: "erasures", Condition: tc.condition, Message: "Invented note with the specifics."}
		view, severity, title := s.alertCause(t.Context(), nil, a)
		if view == nil || view.Code != tc.condition || severity != tc.severity || view.Severity != tc.severity {
			t.Fatalf("%s: %+v %q", tc.condition, view, severity)
		}
		if title == "" || title == tc.condition || strings.HasPrefix(view.Summary, "The work failed") || view.Summary == a.Message {
			t.Fatalf("%s: title %q, summary %q", tc.condition, title, view.Summary)
		}
		for _, word := range []string{"ledger", "WAL", "write-ahead", "MAC"} {
			if strings.Contains(title, word) || strings.Contains(view.Summary, word) {
				t.Errorf("%s: %q in %q / %q", tc.condition, word, title, view.Summary)
			}
		}
		if view.Evidence["detail"] != a.Message {
			t.Errorf("%s: the alert's message is not kept as a fact: %v", tc.condition, view.Evidence)
		}
		if other, dup := seen[title]; dup {
			t.Errorf("%s and %s share a title", tc.condition, other)
		}
		seen[title] = tc.condition
	}
}
