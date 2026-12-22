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
	s.State = Ready
	s.Candidate = nil
	if !s.CanConvert(version) {
		t.Fatal("fresh installation refused")
	}
}
