package redfish

import (
	"net/http"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

func TestHTTPSWriteAllowlist(t *testing.T) {
	p := profiles["dmtf-reset"]
	if !allowedWrite(p, "BMC", http.MethodPost, replacePath) ||
		!allowedWrite(p, "BMC", http.MethodPost, managerPath("BMC")+resetSuffix) {
		t.Fatal("documented certificate and BMC reset actions were refused")
	}
	for _, path := range []string{
		replacePath + "?x=y", replacePath + "/", "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset",
		managerPath("other") + resetSuffix, managerPath("BMC") + "/Actions/Manager.ResetToDefaults",
	} {
		if allowedWrite(p, "BMC", http.MethodPost, path) {
			t.Errorf("allowed unexpected destination %s", path)
		}
	}
	if allowedWrite(p, "BMC", http.MethodDelete, replacePath) ||
		allowedWrite(profiles["dmtf"], "BMC", http.MethodPost, managerPath("BMC")+resetSuffix) ||
		allowedWrite(profiles["xclarity"], "BMC", http.MethodPost, replacePath) {
		t.Fatal("allowed an operation outside the selected profile")
	}
}

func TestHTTPSBinding(t *testing.T) {
	a := New()
	for _, id := range []string{"1", "BMC", "iDRAC.Embedded.1"} {
		if err := a.CheckBinding(adapters.Binding{Kind: KindHTTPS, Params: map[string]string{ParamManager: id}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"", "..", "BMC/../Other", "BMC%2fother", "BMC?other"} {
		if a.CheckBinding(adapters.Binding{Kind: KindHTTPS, Params: map[string]string{ParamManager: id}}) == nil {
			t.Errorf("allowed unexpected manager identifier %q", id)
		}
	}
}
