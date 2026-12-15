package vcenter

import (
	"net/http"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

func TestMachineSSLWriteAllowlist(t *testing.T) {
	t.Parallel()
	if !allowedWrite(http.MethodPut, tlsPath) {
		t.Fatal("documented Machine SSL operation was refused")
	}
	for _, path := range []string{tlsPath + "/", tlsPath + "?action=renew", tlsPath + "/../../session", "/api/appliance/services"} {
		if allowedWrite(http.MethodPut, path) {
			t.Errorf("allowed unexpected destination %s", path)
		}
	}
	if allowedWrite(http.MethodDelete, tlsPath) {
		t.Fatal("allowed certificate deletion")
	}
}

func TestMachineSSLBinding(t *testing.T) {
	t.Parallel()
	a := New()
	if err := a.CheckBinding(adapters.Binding{Kind: KindMachineSSL}); err != nil {
		t.Fatal(err)
	}
	for _, b := range []adapters.Binding{
		{Kind: "esxi"},
		{Kind: KindMachineSSL, Params: map[string]string{"node": "host-1"}},
	} {
		if a.CheckBinding(b) == nil {
			t.Fatalf("allowed unexpected binding %+v", b)
		}
	}
}
