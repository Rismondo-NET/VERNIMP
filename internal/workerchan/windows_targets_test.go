package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func farmOf(n int) string {
	var nodes []string
	for i := range n {
		nodes = append(nodes, fmt.Sprintf("fs%02d.lab.example", i))
	}
	return strings.Join(nodes, ",")
}

// Only an AD FS binding may ask about a certificate that is not selected yet.
func TestFarmReadNamesACertificate(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("a", 64)
	for _, tc := range []struct {
		b     Binding
		fp    string
		valid bool
	}{
		{Binding{Kind: "adfs", Params: map[string]string{"nodes": "fs1.lab.example"}}, fp, true},
		{Binding{Kind: "adfs", Params: map[string]string{"nodes": "fs1.lab.example"}}, "AB", false},
		{Binding{Kind: "wap", Params: map[string]string{}}, fp, false},
	} {
		if got := (Operation{Kind: ReadBinding, Binding: &tc.b, Fingerprint: tc.fp}).Validate() == nil; got != tc.valid {
			t.Errorf("%s with %q accepted = %v", tc.b.Kind, tc.fp, got)
		}
	}
	two := Operation{Kind: Inventory, Bindings: []Binding{
		{Kind: "adfs", Params: map[string]string{"nodes": "fs1.lab.example"}}, {Kind: "adfs", Params: map[string]string{"nodes": "fs2.lab.example"}},
	}}
	if two.Validate() == nil {
		t.Error("two farms on one host were accepted")
	}
}

// The agent on the primary server changes servers that have settings of their own here.
func TestFarmServersKeepTheirOwnSettings(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	add := func(name, environment, state, mode, report string) {
		t.Helper()
		key, suspension := store.NewID("key"), ""
		if state == "suspended" {
			state, suspension = "active", "host_suspended_after_restore"
		}
		if _, err := c.DB.SQL().ExecContext(context.Background(), `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,mode,created_ms,receipt_digest,csr,suspension_reason,windows_role_report)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, store.NewID("wrk"), name, "192.0.2.9", environment, key, state, mode, store.Ms(c.Clock.Now()), key, []byte("x"), suspension, report); err != nil {
			t.Fatal(err)
		}
	}
	add("fs2.lab.example", "lab", "active", ModeDeliver, "local:adfs")
	add("FS3.lab.example", "lab", "active", "inspect", "")
	add("fs4.lab.example", "production", "active", ModeDeliver, "")
	add("fs5.lab.example", "lab", "suspended", ModeDeliver, "")
	add("fs6.lab.example", "lab", "revoked", "inspect", "") // its record says nothing about the server any more
	add("fs7.lab.example", "lab", "active", ModeDeliver, rolesBlocked)
	add("other.lab.example", "production", "active", "inspect", "")
	add("other", "production", "active", "inspect", "")
	add("fs6", "lab", "revoked", "inspect", "")
	nodes := []string{"fs1.lab.example", "fs2.lab.example", "fs3.lab.example", "fs4.lab.example", "fs5.lab.example", "fs6.lab.example", "fs7.lab.example", "fs8.lab.example"}
	check := func(environment string, restricted, short []string) {
		t.Helper()
		got, err := c.FarmServers(context.Background(), Host{ID: "wrk_primary", Hostname: "FS1.lab.example", Environment: environment}, nodes)
		if err != nil || !slices.Equal(got.Restricted, restricted) || !slices.Equal(got.ShortNamed, short) || !slices.Equal(got.Unenrolled, []string{"fs6.lab.example", "fs8.lab.example"}) {
			t.Errorf("behind a %s host: %+v, %v", environment, got, err)
		}
	}
	check("lab", []string{"fs3.lab.example", "fs4.lab.example", "fs5.lab.example", "fs7.lab.example"}, nil)
	check("production", []string{"fs3.lab.example", "fs5.lab.example", "fs7.lab.example"}, nil)
	// A name without its domain can be the farm server, whatever its settings are.
	add("FS8", "lab", "active", ModeDeliver, "")
	check("production", []string{"fs3.lab.example", "fs5.lab.example", "fs7.lab.example"}, []string{"fs8"})
	// The lease asks in its own transaction, for a change only.
	lease := func(kind, second string) (err error) {
		return errors.Join(c.DB.Tx(context.Background(), func(tx *sql.Tx) error {
			err = authorizeFarm(context.Background(), tx, Host{ID: "wrk_primary", Hostname: "fs1.lab.example", Environment: "production"},
				Operation{Kind: kind, Binding: &Binding{Kind: FederationBinding, Params: map[string]string{"nodes": "fs1.lab.example," + second}}})
			return nil
		}), err)
	}
	for second, want := range map[string]error{"fs2.lab.example": nil, "fs4.lab.example": nil, "fs3.lab.example": ErrConflict, "fs5.lab.example": ErrConflict, "fs7.lab.example": ErrConflict, "fs8.lab.example": ErrConflict} {
		if err := lease(Bind, second); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Errorf("a change that reaches %s: %v", second, err)
		}
		if err := lease(ReadBinding, second); err != nil {
			t.Errorf("a read of a farm with %s: %v", second, err)
		}
	}
}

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
		{"adfs", map[string]string{"nodes": "fs1.lab.example"}, true},
		{"adfs", map[string]string{"nodes": "fs1.lab.example,fs2.lab.example"}, true},
		{"adfs", map[string]string{}, false},
		{"adfs", map[string]string{"nodes": ""}, false},
		{"adfs", map[string]string{"nodes": "fs1"}, false},
		{"adfs", map[string]string{"nodes": "FS1.lab.example"}, false},
		{"adfs", map[string]string{"nodes": "fs2.lab.example,fs1.lab.example"}, false},
		{"adfs", map[string]string{"nodes": "fs1.lab.example,fs1.lab.example"}, false},
		{"adfs", map[string]string{"nodes": "fs1.lab.example, fs2.lab.example"}, false},
		{"adfs", map[string]string{"nodes": "fs1.lab.example,"}, false},
		{"adfs", map[string]string{"nodes": "fs1.lab.example", "host": "sts.lab.example"}, false},
		{"adfs", map[string]string{"nodes": farmOf(32)}, true},
		{"adfs", map[string]string{"nodes": farmOf(33)}, false},
		{"nps", map[string]string{"policy": "VERNIMP lab Büro & Gast"}, true},
		{"nps", map[string]string{"policy": `<"Wi-Fi"> 100% \ 'Büro' = 東京 📶`}, true},
		{"nps", map[string]string{"policy": strings.Repeat("ü", 256)}, true},
		{"nps", map[string]string{"policy": strings.Repeat("ü", 257)}, false},
		{"nps", map[string]string{"policy": strings.Repeat("📶", 129)}, false},
		{"nps", map[string]string{"policy": "Wi-Fi "}, false},
		{"nps", map[string]string{"policy": "\u00a0Wi-Fi"}, false},
		{"nps", map[string]string{"policy": "Wi\tFi"}, false},
		{"nps", map[string]string{"policy": "Wi\u200bFi"}, false},
		{"nps", map[string]string{"policy": "Wi\u202eFi"}, false},
		{"nps", map[string]string{"policy": "Wi\u2028Fi"}, false},
		{"nps", map[string]string{"policy": "Wi\ue000Fi"}, false},
		{"nps", map[string]string{"policy": "Wi\ufffdFi"}, false},
		{"nps", map[string]string{"policy": "Wi\xffFi"}, false},
		{"nps", map[string]string{"policy": ""}, false},
		{"nps", map[string]string{"policy": "Wi-Fi", "service": "x"}, false},
		{"nps", map[string]string{}, false},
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

// Another server of a farm gets the certificate into its store only. AD FS uses
// it there too, so its key goes into the classic provider as well.
func TestLegacyKeyFollowsTheFarmsCertificate(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	ctx := context.Background()
	needed := func() (out bool) {
		t.Helper()
		if err := c.DB.Tx(ctx, func(tx *sql.Tx) (err error) {
			out, err = needsLegacyKey(ctx, tx, "dep_test")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	pair := func(id, kind, certificate string) {
		t.Helper()
		if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms)
			VALUES(?,'cn_other','con_other',?,?,'{}',0)`, id, certificate, kind); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con_other','other','test','other.test',443,'lab',0)`,
		`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('cn_other','other','test','con_other','lab',0)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt_other','other','[]','ca_test','{}','lab',0)`,
	} {
		if _, err := c.DB.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	pair("b_sql", SQLServerBinding, "crt_test")
	pair("b_farm", FederationBinding, "crt_other")
	if needed() {
		t.Error("SQL Server on another host, or the farm of another certificate, chose the provider here")
	}
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE bindings SET certificate_id='crt_test' WHERE id='b_farm'`); err != nil {
		t.Fatal(err)
	}
	if !needed() {
		t.Error("the farm's certificate was offered with a newer key")
	}
}

func TestIssuerInUse(t *testing.T) {
	c, _, p := newTestChannel(t)
	ask := func(fingerprint string) string {
		t.Helper()
		got, err := c.IssuerInUse(t.Context(), Host{ID: p.id}, fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := ask("a"); got != "" {
		t.Fatalf("no inspection yet: %q", got)
	}
	if _, err := c.DB.SQL().ExecContext(t.Context(), `UPDATE worker_hosts SET certificates_in_use=? WHERE id=?`,
		store.JSONString([]CertificateInUse{{Fingerprint: "a", Issuer: "Example CA"}}), p.id); err != nil {
		t.Fatal(err)
	}
	if ask("a") != "Example CA" || ask("b") != "" {
		t.Fatal("wrong issuer")
	}
}
