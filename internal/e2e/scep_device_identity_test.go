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
	// Without a list. Only administrators of the tenant change the mark or say
	// yes to other groups, and only they see what Intune calls its profiles.
	open := body(ca)
	open["name"], open["names"] = "All laptops", map[string]any{}
	open["intune"] = map[string]any{"tenantId": "00000000-0000-4000-8000-0000000000aa", "clientId": "00000000-0000-4000-8000-0000000000bb"}
	s.want(operator, 403, "POST", scepProfiles, open)
	s.want(viewer, 403, "POST", scepProfiles, open)
	all := customer.must(t, 201, "POST", scepProfiles, open)
	if all["withoutList"] != true || all["status"] != "proof_needed" || all["deviceEnrollment"].(map[string]any)["state"] != "unread" {
		t.Fatalf("the new profile without a list: %v, status %v, %v", all["withoutList"], all["status"], all["deviceEnrollment"])
	}
	path = scepProfiles + "/" + all["id"].(string)
	for _, route := range []string{"/intune-mark", "/intune-assignments"} {
		s.want(operator, 403, "POST", path+route, map[string]any{})
		s.want(viewer, 403, "POST", path+route, map[string]any{})
		s.want(other, 404, "POST", path+route, map[string]any{})
	}
	s.want(operator, 403, "GET", path+"/intune-script", nil)
	s.want(viewer, 403, "GET", path+"/intune-script", nil)
	s.want(other, 404, "GET", path+"/intune-script", nil)
	_, err = s.cell("alpha").ExecContext(w.ctx, "UPDATE scep_device_proofs SET problem='open',about='Private name',detail='Private reason' WHERE profile_id=?", all["id"])
	cellOK(t, err)
	for _, who := range []struct {
		s     cellClient
		names bool
	}{{customer, true}, {operator, false}, {viewer, false}} {
		one := who.s.must(t, 200, "GET", path, nil)["deviceEnrollment"].(map[string]any)
		rows := who.s.must(t, 200, "GET", scepProfiles, nil)["profiles"].([]any)
		for _, row := range rows {
			if row := row.(map[string]any); row["id"] == all["id"] {
				listed := row["deviceEnrollment"].(map[string]any)
				if one["state"] != "open" || listed["state"] != "open" || (one["intuneProfile"] != nil) != who.names || (one["detail"] != nil) != who.names || (listed["intuneProfile"] != nil) != who.names || (listed["detail"] != nil) != who.names {
					t.Errorf("names for administrators %v: %v and %v", who.names, one, listed)
				}
			}
		}
	}
	// The groups and their revision are for the same people as the names.
	_, err = s.cell("alpha").ExecContext(w.ctx, `UPDATE scep_device_proofs SET lost='',problem='confirm',asking=1,assigned='group',pinned='{"id":"own"}' WHERE profile_id=?`, all["id"])
	cellOK(t, err)
	for who, sees := range map[*cellClient]bool{&customer: true, &operator: false, &viewer: false} {
		one := who.must(t, 200, "GET", path, nil)["deviceEnrollment"].(map[string]any)
		if one["state"] != "confirm" || (one["assignmentsRevision"] != nil) != sees || (one["assignments"] != nil) != sees {
			t.Errorf("groups for administrators %v: %v", sees, one)
		}
	}
}
