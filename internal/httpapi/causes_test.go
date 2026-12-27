package httpapi

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestADCSListWarning(t *testing.T) {
	s := new(Server)
	v, severity, title := s.alertCause(t.Context(), nil, store.Alert{ObjectType: "ca_profile", Condition: cause.ADCSListUnknown})
	if severity != "warning" || v.Severity != "warning" || title == "" {
		t.Fatalf("status unknown must be a named warning: %+v, %s, %q", v, severity, title)
	}
}

func TestServingCauseUsesLatestNamedLeaf(t *testing.T) {
	t.Parallel()
	first := store.Endpoint{Host: "host.test", Port: 443, SNI: "one.test"}
	other := first
	other.SNI = "two.test"
	places := []store.DeploymentBinding{
		{BindingID: "one", Endpoints: []store.Endpoint{first}},
		{BindingID: "two", Endpoints: []store.Endpoint{other}},
	}
	wrong := store.Observation{BindingID: "one", Host: first.Host, Port: first.Port, SNI: first.SNI,
		Purpose: "deploy", Expected: "wanted", ServedLeafFP: "old"}
	missing := wrong
	missing.Error, missing.ServedLeafFP = "unreachable", ""
	otherWrong := wrong
	otherWrong.BindingID, otherWrong.SNI = "two", other.SNI
	ignored := wrong
	ignored.Purpose = "rollback"
	obs := []store.Observation{wrong, missing, ignored, otherWrong}
	got := notify.ServingCause(places, obs)
	if got.Code != cause.ServedOtherCertificate || got.Evidence["bindingId"] != "two" || got.Evidence["servedFingerprint"] != "old" {
		t.Fatalf("prefer an actual mismatch in a mixed failure: %+v", got)
	}
	if all := got.Evidence["endpoints"].([]map[string]any); len(all) != 2 || all[1]["servedFingerprint"] != nil || all[0]["bindingId"] != "two" {
		t.Fatalf("older leaf reused for unavailable endpoint: %+v", all)
	}
	got = notify.ServingCause(places[:1], obs)
	if got.Code != cause.EndpointNotObservable || got.Evidence["bindingId"] != "one" {
		t.Fatalf("removed endpoint influenced cause: %+v", got)
	}
	recovered := wrong
	recovered.FingerprintMatch, recovered.ServedLeafFP = true, wrong.Expected
	if got := notify.ServingCause(places[:1], append(obs, recovered)); got.Code != "" {
		t.Fatalf("still reporting a problem after recovery: %+v", got)
	}
}
