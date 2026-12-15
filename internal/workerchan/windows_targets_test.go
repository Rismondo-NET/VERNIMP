package workerchan

import "testing"

func TestWindowsTargetSelectors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		kind   string
		params map[string]string
		valid  bool
	}{
		{"ldaps", map[string]string{"dc_fqdn": "dc01.lab.example"}, true},
		{"ldaps", map[string]string{"dc_fqdn": "dc01"}, false},
		{"ldaps", map[string]string{"dc_fqdn": "dc01.lab.example", "port": "3269"}, false},
		{"winrm_https", map[string]string{"address": "*"}, true},
		{"winrm_https", map[string]string{"address": "IP:2001:db8::1"}, true},
		{"winrm_https", map[string]string{"address": "IP:fe80::1%12"}, false},
		{"winrm_https", map[string]string{"address": "IP:::ffff:192.0.2.1"}, false},
		{"winrm_https", map[string]string{"address": "*", "transport": "HTTP"}, false},
		{"sstp", map[string]string{}, true},
		{"sstp", map[string]string{"option.sstp_owner": "IIS wildcard"}, true},
		{"sstp", map[string]string{"option.sstp_owner": "Any"}, false},
		{"rds_role", map[string]string{"role": "RDWebAccess"}, true},
		{"rds_role", map[string]string{"role": "RDPublishing"}, true},
		{"rds_role", map[string]string{"role": "RDRedirector"}, true},
		{"rds_role", map[string]string{"role": "RDGateway"}, false},
		{"rds_role", map[string]string{"role": "RDPublishing", "broker": "remote.example"}, false},
	}
	for _, tc := range cases {
		b := Binding{Kind: tc.kind, Params: tc.params}
		if got := (Operation{Kind: ReadBinding, Binding: &b}).Validate() == nil; got != tc.valid {
			t.Errorf("%s %v accepted = %v, want %v", tc.kind, tc.params, got, tc.valid)
		}
	}
}

func TestWindowsInventoryDoesNotReadOneSSTPPlaceTwice(t *testing.T) {
	t.Parallel()
	o := Operation{Kind: Inventory, Bindings: []Binding{
		{Kind: "sstp", Params: map[string]string{}},
		{Kind: "sstp", Params: map[string]string{"option.sstp_owner": "IIS wildcard"}},
	}}
	if o.Validate() == nil {
		t.Fatal("accepted the same SSTP binding with two delivery options")
	}
}
