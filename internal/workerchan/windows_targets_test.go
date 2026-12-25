package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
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
		{"exchange", map[string]string{}, true},
		{"exchange", map[string]string{"option.replaces": strings.Repeat("a", 64)}, true},
		{"exchange", map[string]string{"option.replaces": ""}, false},
		{"exchange", map[string]string{"option.replaces": strings.Repeat("A", 64)}, false},
		{"exchange", map[string]string{"option.replaces": strings.Repeat("a", 40)}, false},
		{"exchange", map[string]string{"option.replaces": strings.Repeat("a", 64), "connector": "x"}, false},
		{"exchange", map[string]string{"connector": "Default Frontend EX1"}, false},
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

// Only an import for Exchange names the certificate that it replaces: other
// services get theirs as before.
func TestImportNamesWhatItReplacesInExchange(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	replaces := func() (out *string) {
		t.Helper()
		if err := c.DB.Tx(t.Context(), func(tx *sql.Tx) (err error) {
			out, err = importReplaces(t.Context(), tx, "job_test")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for kind, want := range map[string]bool{"iis": false, ExchangeBinding: true} {
		if _, err := c.DB.SQL().ExecContext(t.Context(), `DELETE FROM deployment_bindings WHERE deployment_id='dep_test'`); err != nil {
			t.Fatal(err)
		}
		if _, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,previous,replaces,replaces_fp,state)
			VALUES('dep_test',?,'b_test',?,'{}','[]',?,?,'planned')`, kind, kind, fpB, fpB); err != nil {
			t.Fatal(err)
		}
		if got := replaces(); (got != nil) != want || want && *got != fpB {
			t.Errorf("%s: replaces %v", kind, got)
		}
	}
}

// An agent before 1.1.48 would carry out the import all the same, and
// Exchange would use the certificate at once. So such an agent gets neither the
// lease nor the artifact, also when it was newer as the import was offered. The
// offer does not stay either: it would stand before the update of the agent.
func TestImportForExchangeWaitsForTheAgent(t *testing.T) {
	t.Parallel()
	place := Binding{Kind: ExchangeBinding, Params: map[string]string{ExchangeReplacesOption: fpB}}
	f := newGateFixture(t, place)
	f.exec(`UPDATE worker_hosts SET windows_roles='exchange'`)
	poll := func(payload string) Lease {
		t.Helper()
		l, err := f.c.PollBinary(t.Context(), f.p, "0.1.40", "", AgentPoll{Supported: true, WindowsPayloadVersion: payload, WindowsRoleReport: "managed:exchange"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Password.Zero(); l.ArtifactToken.Zero() })
		return l
	}
	why := func(attempt int) string {
		t.Helper()
		var wait *engine.Wait
		if _, err := f.call(attempt, 1, gateImport); !errors.As(err, &wait) {
			t.Fatalf("no wait: %v", err)
		}
		return wait.Reason
	}
	const old = "Waiting for an update of the agent on "
	poll("1.1.47")
	if got := why(1); !strings.HasPrefix(got, old) || !strings.Contains(got, exchangePayload) {
		t.Fatalf("offered to an older agent: %q", got)
	}
	poll(exchangePayload)
	if got := why(1); strings.HasPrefix(got, old) {
		t.Fatal(got)
	}
	// Another version polls between the offer and the lease. No update runs.
	if l := poll("1.1.47"); l.ID != "" || len(l.ArtifactToken.Reveal()) != 0 || len(l.Password.Reveal()) != 0 {
		t.Fatalf("an agent that does not hide the import got %s", l.Operation.Kind)
	}
	if n := f.count(`SELECT count(*) FROM worker_operations WHERE state='offered'`); n != 0 {
		t.Fatalf("%d offers stay before the update", n)
	}
	if got := why(1); !strings.HasPrefix(got, old) {
		t.Fatal(got)
	}
	poll(exchangePayload)
	why(1)
	if l := poll(exchangePayload); l.Operation.Kind != ImportPFX || l.Replaces == nil || len(l.ArtifactToken.Reveal()) == 0 {
		t.Fatalf("the current agent got %q, replaces %v", l.Operation.Kind, l.Replaces)
	}
}

// The review of a setup says who uses the old certificate, which names it has,
// and what else Exchange can move by itself. All of it comes from the settings
// that the last inspection read. No port shows a send connector.
func TestReplacedInUse(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	n := 0
	id := func() string { n++; return fmt.Sprintf("00000000-0000-0000-0000-%012d", n) }
	inspected := func(plan []PlannedService, services bool) {
		t.Helper()
		r := InventoryResult{Bindings: []Selection{}, Discovery: &Discovery{Coverage: map[string]string{}, Uses: []CertificateUse{}}, Certificates: []Installed{
			{Fingerprint: fpA, NotAfter: clk.Now(), Details: &CertificateDetails{CommonName: "mail.example.test", Issuer: "Example CA", DNSNames: []string{"mail.example.test"}, MoreDNSNames: true}}, {Fingerprint: fpB, NotAfter: clk.Now()}}}
		if services {
			// What the ports say is another list, and it is cut short here.
			r.Discovery.Services = []ServiceCertificates{{Service: ExchangeBinding, State: "truncated", Uses: []ServiceUseSeen{{Place: "IMAP", Fingerprint: fpB}}, Plan: plan}}
			if !r.Discovery.validServices(true) {
				t.Fatal("the server refuses this report")
			}
		}
		op := id()
		if _, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms) VALUES(?1,?1,?2,'job_test','reported','{"kind":"inventory"}',0)`, op, p.id); err != nil {
			t.Fatal(err)
		}
		if _, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,binding,result) VALUES(?,?,'job_test',0,'inventory','',?)`, op, p.id, store.JSONString(r)); err != nil {
			t.Fatal(err)
		}
	}
	replaced := func(fp string) (used, changes string, err error) {
		got, err := ReplacedInUse(t.Context(), c.DB.SQL(), p.id, ExchangeBinding, fp)
		if got == nil {
			return "", "", err
		}
		words := func(list []store.SetupService) string {
			var out []string
			for _, s := range list {
				out = append(out, fmt.Sprintf("%s %s %v %v", s.Kind, s.Name, s.Ports, s.Named))
			}
			return strings.Join(out, ", ")
		}
		if got.Name != "mail.example.test" || got.Issuer != "Example CA" || !got.MoreNames || !slices.Equal(got.Names, []string{"mail.example.test"}) {
			t.Errorf("certificate: %+v", got)
		}
		return words(got.UsedBy), words(got.CanChange), err
	}
	service := func(kind, name string, ports []int, fp ...string) PlannedService {
		return PlannedService{ID: id(), Kind: kind, Name: name, Ports: ports, Moves: kind == "hub" || len(fp) == 0, Certificates: append([]string{}, fp...)}
	}
	front := service("front", "Default Frontend EX1", []int{25, 587}, fpA)
	hub := service("hub", "Relay between servers", []int{2600}, fpB)
	other := service("front", "Scanner", []int{26}, fpB)
	send := service("send", "Outbound", []int{}, fpA)
	send.Named = true
	pop := service("mail", "POP", []int{})
	pop.ID = "POP"

	if _, _, err := replaced(fpA); !errors.Is(err, ErrNoPlan) {
		t.Fatalf("nothing is known yet: %v", err)
	}
	inspected([]PlannedService{front, hub, other, send, pop}, true)
	inspected(nil, false) // says nothing about services
	used, changes, err := replaced(fpA)
	if err != nil || used != "front Default Frontend EX1 [25 587] false, send Outbound [] true" || changes != "hub Relay between servers [2600] false, mail POP [] false" {
		t.Fatalf("%q, %q, %v", used, changes, err)
	}
	// Only the send connector changes, and it is number 25.
	all := []PlannedService{}
	for i := range 24 {
		all = append(all, service("front", fmt.Sprintf("Relay %d", i), []int{3000 + i}, fpB))
	}
	inspected(append(all, send), true)
	if used, changes, err = replaced(fpA); err != nil || used != "send Outbound [] true" || changes != "" {
		t.Fatalf("%q, %q, %v", used, changes, err)
	}
	inspected(all, true)
	if _, _, err := replaced(fpA); !errors.Is(err, ErrNotUsed) {
		t.Fatalf("nobody uses it: %v", err)
	}
	// An older agent, or a list that was not complete.
	inspected(nil, true)
	if _, _, err := replaced(fpA); !errors.Is(err, ErrNoPlan) {
		t.Fatalf("no plan: %v", err)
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
