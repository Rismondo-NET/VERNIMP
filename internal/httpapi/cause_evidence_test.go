package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCauseViewsAlwaysSerializeEvidenceObject(t *testing.T) {
	t.Parallel()
	s := &Server{}
	check := func(v *causeView, wantFields int) {
		t.Helper()
		wire, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct{ Evidence map[string]any }
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Evidence == nil || len(decoded.Evidence) != wantFields {
			t.Errorf("%s evidence must be an object with %d fields", v.Code, wantFields)
		}
	}
	for _, code := range []string{
		cause.DestinationAddressesPending, cause.ManualCSRReady, cause.AgentUpdateReleaseHalted,
		cause.AgentUpdateSlotStalled, cause.AgentUpdateRetriesExhausted,
	} {
		v, _, _ := s.alertCause(t.Context(), nil, store.Alert{Condition: code, Message: "Operator note."})
		check(v, 0)
	}
	check(&causeView{Code: "direct"}, 0)
	check(newCause(cause.Cause{Code: cause.AuditChain, Evidence: map[string]any{"detail": "test"}}, false, "error"), 1)
}
