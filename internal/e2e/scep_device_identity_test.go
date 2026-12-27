package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

// A device identity profile belongs to one tenant and needs the same role as
// any other profile. Its kind stays. All IDs are invented.
func TestTenantDeviceIdentityProfiles(t *testing.T) {
	w, opt := cellWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1:8443"
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	operator := s.person("operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha")
	viewer := s.person("viewer", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	other := s.person("other-customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	body := func(ca string) map[string]any {
		return map[string]any{"name": "Wi-Fi laptops", "kind": "device_identity", "caId": ca, "authorization": "intune",
			"names": map[string]any{"commonNames": []string{"0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d"}}}
	}
	ca := id(w, customer.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Own CA", "environment": "lab", "ekuTemplate": "tls_client"}))
	servers := id(w, customer.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Server CA", "environment": "lab"}))
	theirCA := id(w, other.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Their CA", "environment": "lab", "ekuTemplate": "tls_client"}))
	s.want(customer, 400, "POST", scepProfiles, body(servers))
	s.want(operator, 403, "POST", scepProfiles, body(ca))
	s.want(viewer, 403, "POST", scepProfiles, body(ca))
	s.want(customer, 400, "POST", scepProfiles, body(theirCA))
	mine := customer.must(t, 201, "POST", scepProfiles, body(ca))
	if mine["kind"] != "device_identity" || mine["status"] != "connect_needed" {
		t.Fatalf("the new profile: kind %v, status %v", mine["kind"], mine["status"])
	}
	path := scepProfiles + "/" + mine["id"].(string)
	s.want(viewer, 200, "GET", path, nil)
	s.want(other, 404, "GET", path, nil)
	s.want(other, 404, "PUT", path, body(theirCA))
	s.want(operator, 403, "PUT", path, body(ca))
	// Another kind is a new profile, not a change.
	change := body(ca)
	change["kind"] = ""
	change["names"] = map[string]any{"dns": []string{"*.lab.example.test"}}
	change["extendedKeyUsages"] = []string{"server_auth"}
	s.want(customer, 400, "PUT", path, change)
	if got := customer.must(t, 200, "GET", path, nil); got["kind"] != "device_identity" {
		t.Fatalf("the kind after a refused change: %v", got["kind"])
	}
}
