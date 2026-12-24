package updates

import "testing"

func TestConversionAfterUpdate(t *testing.T) {
	const version = "0.1.38"
	s := Status{Installed: version, State: Complete, RequestID: "update_fixture", Candidate: &Candidate{Version: version}}
	if !s.CanConvert(version) || s.CanConvert("0.1.37") {
		t.Fatal("completed update not bound to installed version")
	}
	s.State = Prepared
	if s.CanConvert(version) {
		t.Fatal("accepted a staged update")
	}
	for state, want := range map[string]bool{Failed: true, Recovery: false, Installing: false, Preparing: false} {
		failed := Status{Installed: version, State: state, Cause: "fixture", Candidate: s.Candidate}
		if failed.CanConvert(version) != want || failed.CanConvert("0.1.37") {
			t.Fatalf("%s", state)
		}
	}
	s.State = Ready
	s.Candidate = nil
	if !s.CanConvert(version) {
		t.Fatal("fresh installation refused")
	}
}
