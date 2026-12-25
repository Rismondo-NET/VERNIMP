package workerchan

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	fpA = strings.Repeat("a", 64)
	fpB = strings.Repeat("b", 64)
	fpC = strings.Repeat("c", 64)
)

func ldaps() *Binding {
	return &Binding{Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc.lab.example"}}
}

func str(s string) *string { return &s }

func TestInitializationOperationShapes(t *testing.T) {
	t.Parallel()
	iis := &Binding{Kind: "iis", Params: map[string]string{"site": "Default", "ip": "*", "port": "443", "hostname": ""}}
	for _, tc := range []struct {
		name string
		op   Operation
		ok   bool
	}{
		{"preflight", Operation{Kind: PreflightBinding, Binding: ldaps()}, true},
		{"preflight with target", Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpA}, true},
		{"preflight of another kind", Operation{Kind: PreflightBinding, Binding: iis}, false},
		{"preflight with previous", Operation{Kind: PreflightBinding, Binding: ldaps(), Previous: str("")}, false},
		{"preflight with a choice", Operation{Kind: PreflightBinding, Binding: ldaps(), Initialize: InitializeAdoptServed}, false},
		{"adopt", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(fpA), Initialize: InitializeAdoptServed}, true},
		{"adopt of another leaf", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(fpB), Initialize: InitializeAdoptServed}, false},
		{"first", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}, true},
		{"first over a baseline", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(fpB), Initialize: InitializeFirstActivation}, false},
		{"no choice", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str("")}, false},
		{"unknown choice", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: "rotate"}, false},
		{"no previous", Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Initialize: InitializeFirstActivation}, false},
		{"no leaf", Operation{Kind: InitializeBinding, Binding: ldaps(), Previous: str(""), Initialize: InitializeFirstActivation}, false},
		{"initialize another kind", Operation{Kind: InitializeBinding, Binding: iis, Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}, false},
		// An ordinary bind cannot carry the choice, so it cannot become a first setup.
		{"bind with a choice", Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}, false},
		{"import with a choice", Operation{Kind: ImportPFX, Fingerprint: fpA, Initialize: InitializeFirstActivation}, false},
	} {
		if err := tc.op.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v", tc.name, err)
		}
	}
	// Every older kind encodes exactly as before.
	if wire, _ := json.Marshal(Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fpA, Previous: str(fpB)}); strings.Contains(string(wire), "initialize") {
		t.Fatalf("bind changed on the wire: %s", wire)
	}
}

func leaf(fp string, managed bool) *LeafFacts {
	return &LeafFacts{Fingerprint: fp, Present: true, HasKey: true, KeyUsable: true, NamesDC: true, ValidNow: true, Usage: UsageServerAuth, Managed: managed}
}

func absent(fp string) *LeafFacts { return &LeafFacts{Fingerprint: fp} }

// The agent's first-setup cases live in LdapsInitialization.Tests.ps1.
// The server additionally checks the NTDS key link for a rotation.
func TestAssessRule(t *testing.T) {
	t.Parallel()
	empty := NTDSStoreFacts{State: StoreRead}
	one := func(fp string) NTDSStoreFacts {
		return NTDSStoreFacts{State: StoreRead, Count: 1, Entries: []NTDSEntry{{Fingerprint: fp, HasKey: true}}}
	}
	none := MachineStoreFacts{State: StoreRead}
	served := func(fp string) LDAPSProbe { return LDAPSProbe{Outcome: ProbeCertificate, Fingerprint: fp} }
	closed := LDAPSProbe{Outcome: ProbeClosedWithoutCertificate}
	unknown := LDAPSProbe{Outcome: ProbeUnknown}
	candidates := func(l ...*LeafFacts) MachineStoreFacts {
		m := MachineStoreFacts{State: StoreRead, Count: len(l)}
		for _, x := range l {
			m.Candidates = append(m.Candidates, *x)
		}
		return m
	}
	unusableKey := leaf(fpA, false)
	unusableKey.KeyUsable = false
	anyUsage := leaf(fpA, false)
	anyUsage.Usage = UsageAny
	foreignTarget := leaf(fpB, false)
	for _, tc := range []struct {
		name, target   string
		p              PreflightResult
		state, reason  string
		baseline       string
		needsImport    bool
		initialization string
	}{
		{"healthy single baseline", "", PreflightResult{Probe: served(fpA), NTDS: one(fpA), Machine: candidates(leaf(fpA, false)), Served: leaf(fpA, false)},
			PreflightRotation, "", fpA, false, ""},
		{"matching NTDS fingerprint without its own key association", fpB, PreflightResult{Probe: served(fpA),
			NTDS:    NTDSStoreFacts{State: StoreRead, Count: 1, Entries: []NTDSEntry{{Fingerprint: fpA, HasKey: false}}},
			Machine: candidates(leaf(fpA, false)), Served: leaf(fpA, false), Target: absent(fpB), Consent: true},
			PreflightRefused, ReasonNTDSKeyMissing, "", false, ""},
		{"single entry, other served", "", PreflightResult{Probe: served(fpB), NTDS: one(fpA), Machine: none, Served: absent(fpB)},
			PreflightRefused, ReasonSelectionUncertain, "", false, ""},
		{"single entry, probe unknown", "", PreflightResult{Probe: unknown, NTDS: one(fpA), Machine: none},
			PreflightUnknown, ReasonProbeUnavailable, "", false, ""},
		{"single entry, closed", "", PreflightResult{Probe: closed, NTDS: one(fpA), Machine: none},
			PreflightRefused, ReasonSelectionUncertain, "", false, ""},
		{"two entries", "", PreflightResult{Probe: served(fpA), NTDS: NTDSStoreFacts{State: StoreRead, Count: 2, Entries: []NTDSEntry{{Fingerprint: fpA}, {Fingerprint: fpB}}}, Machine: none, Served: absent(fpA)},
			PreflightRefused, ReasonStoreAmbiguous, "", false, ""},
		{"store unreadable", "", PreflightResult{Probe: served(fpA), NTDS: NTDSStoreFacts{State: StoreUnavailable}, Machine: none, Served: absent(fpA)},
			PreflightUnknown, ReasonStoreUnavailable, "", false, ""},
		{"pending", fpA, PreflightResult{Probe: closed, NTDS: empty, Machine: none, Target: leaf(fpA, true), Pending: &PendingInitialization{Mode: InitializeFirstActivation, Fingerprint: fpA, Phase: PendingWritten}},
			PreflightPending, ReasonInitializePending, "", false, ""},
		{"adopt the served leaf", "", PreflightResult{Probe: served(fpA), NTDS: empty, Machine: candidates(leaf(fpA, false)), Served: leaf(fpA, false)},
			PreflightAdoptServed, "", fpA, false, InitializeAdoptServed},
		{"adopt the served target, absent store", fpA, PreflightResult{Probe: served(fpA), NTDS: NTDSStoreFacts{State: StoreAbsent}, Machine: candidates(leaf(fpA, false)), Served: leaf(fpA, false), Target: leaf(fpA, false)},
			PreflightAdoptServed, "", fpA, false, InitializeAdoptServed},
		{"served is not the target", fpB, PreflightResult{Probe: served(fpA), NTDS: NTDSStoreFacts{State: StoreAbsent}, Machine: candidates(leaf(fpA, false)), Served: leaf(fpA, false), Target: absent(fpB)},
			PreflightRefused, ReasonServedNotTarget, "", false, ""},
		{"served leaf not local", "", PreflightResult{Probe: served(fpA), NTDS: empty, Machine: none, Served: absent(fpA)},
			PreflightRefused, ReasonServedNotLocal, "", false, ""},
		{"served key unusable", "", PreflightResult{Probe: served(fpA), NTDS: empty, Machine: candidates(unusableKey), Served: unusableKey},
			PreflightRefused, ReasonServedKeyUnusable, "", false, ""},
		{"served without explicit usage", "", PreflightResult{Probe: served(fpA), NTDS: empty, Machine: candidates(anyUsage), Served: anyUsage},
			PreflightRefused, ReasonServedNotEligible, "", false, ""},
		{"served, machine store unreadable", "", PreflightResult{Probe: served(fpA), NTDS: empty, Machine: MachineStoreFacts{State: StoreUnavailable}},
			PreflightUnknown, ReasonMachineStoreUnavailable, "", false, ""},
		{"empty store, probe unknown", fpA, PreflightResult{Probe: unknown, NTDS: empty, Machine: none, Target: absent(fpA)},
			PreflightUnknown, ReasonProbeUnavailable, "", false, ""},
		{"first activation before import", fpA, PreflightResult{Probe: closed, NTDS: empty, Machine: none, Target: absent(fpA)},
			PreflightFirstActivation, "", "", true, InitializeFirstActivation},
		{"first activation after import", fpA, PreflightResult{Probe: closed, NTDS: empty, Machine: candidates(leaf(fpA, true)), Target: leaf(fpA, true)},
			PreflightFirstActivation, "", "", false, InitializeFirstActivation},
		{"nothing served, no target", "", PreflightResult{Probe: closed, NTDS: empty, Machine: none},
			PreflightNoCertificate, "", "", false, ""},
		{"closed, but a candidate", fpA, PreflightResult{Probe: closed, NTDS: empty, Machine: candidates(leaf(fpB, false)), Target: absent(fpA)},
			PreflightRefused, ReasonCandidatesPresent, "", false, ""},
		{"closed, candidates beyond the list", fpA, PreflightResult{Probe: closed, NTDS: empty, Machine: MachineStoreFacts{State: StoreRead, Count: 17, Candidates: []LeafFacts{*leaf(fpA, true)}}, Target: leaf(fpA, true)},
			PreflightRefused, ReasonCandidatesPresent, "", false, ""},
		{"closed, machine store unreadable", fpA, PreflightResult{Probe: closed, NTDS: empty, Machine: MachineStoreFacts{State: StoreUnavailable}},
			PreflightUnknown, ReasonMachineStoreUnavailable, "", false, ""},
		{"target present, not managed", fpB, PreflightResult{Probe: closed, NTDS: empty, Machine: candidates(foreignTarget), Target: foreignTarget},
			PreflightRefused, ReasonTargetUnusable, "", false, ""},
	} {
		a := Assess(tc.p, tc.target)
		mode, baseline, ok := a.Initialization()
		if a.State != tc.state || a.Reason != tc.reason || a.Baseline != tc.baseline || a.NeedsImport != tc.needsImport ||
			mode != tc.initialization || ok != (tc.initialization != "") || (ok && baseline != tc.baseline) {
			t.Errorf("%s: got %+v (%q %q %v)", tc.name, a, mode, baseline, ok)
		}
	}
}

func TestPreflightReportIsStrict(t *testing.T) {
	t.Parallel()
	op := Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpB}
	good := `{"probe":{"outcome":"certificate","fingerprint":"` + fpA + `"},"ntds":{"state":"read","count":0,"entries":[]},` +
		`"machine":{"state":"read","count":1,"candidates":[{"fingerprint":"` + fpA + `","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false}]},` +
		`"served":{"fingerprint":"` + fpA + `","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false},` +
		`"target":{"fingerprint":"` + fpB + `","present":false,"has_key":false,"key_usable":false,"names_dc":false,"valid_now":false,"usage":"","managed":false},"consent":true}`
	stored, err := resultFor(op, Report{Status: "ok", Result: json.RawMessage(good)})
	if err != nil {
		t.Fatalf("valid preflight refused: %v", err)
	}
	p, err := ParsePreflightResult(stored, op)
	if err != nil || Assess(p, fpB).Reason != ReasonServedNotTarget || Assess(p, "").State != PreflightAdoptServed || !p.Consent {
		t.Fatalf("stored %s: %+v %v", stored, p, err)
	}
	withNames := func(details string) string {
		return strings.Replace(good, `"served":`, `"served_names":`+details+`,"served":`, 1)
	}
	named := withNames(`{"friendly_name":"Directory service","common_name":"dc.example.test","issuer":"Test CA","dns_names":["dc.example.test"]}`)
	if _, err := resultFor(op, Report{Status: "ok", Result: json.RawMessage(named)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("served names accepted without the feature")
	}
	raw, err := resultForLease(op, Report{Status: "ok", Result: json.RawMessage(named)}, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePreflightResult(raw, op)
	if err != nil || got.ServedNames == nil || got.ServedNames.FriendlyName != "Directory service" ||
		got.ServedNames.CommonName != "dc.example.test" || Assess(got, fpB) != Assess(p, fpB) {
		t.Fatal("display names must survive the round trip without changing eligibility")
	}
	got.Served = absent(fpA)
	if got.valid(op) {
		t.Fatal("a missing local leaf cannot supply a friendly name")
	}
	for name, bad := range map[string]string{
		"embedded newline":       withNames(`{"friendly_name":"bad\nname"}`),
		"invalid thumbprint":     withNames(`{"windows_thumbprint":"not-a-thumbprint"}`),
		"private field":          withNames(`{"subject":"OU=Unknown"}`),
		"case variant":           withNames(`{"Friendly_Name":"Directory service"}`),
		"duplicate display key":  withNames(`{"friendly_name":"one","friendly_name":"two"}`),
		"duplicate key claim":    strings.Replace(good, `"has_key":true`, `"has_key":false,"has_key":true`, 1),
		"mail SAN":               withNames(`{"dns_names":["user@example.test"]}`),
		"long CN":                withNames(`{"common_name":"` + strings.Repeat("x", 65) + `"}`),
		"unknown field":          strings.Replace(good, `"consent":true`, `"consent":true,"verified":true`, 1),
		"served without probe":   strings.Replace(good, `"outcome":"certificate","fingerprint":"`+fpA+`"`, `"outcome":"unknown"`, 1),
		"served is another leaf": strings.Replace(good, `"served":{"fingerprint":"`+fpA, `"served":{"fingerprint":"`+fpC, 1),
		"no target facts":        good[:strings.Index(good, `,"target"`)] + `,"consent":true}`,
		"target is another leaf": strings.Replace(good, `"target":{"fingerprint":"`+fpB, `"target":{"fingerprint":"`+fpC, 1),
		"absent leaf with a key": strings.Replace(good, `"present":false,"has_key":false`, `"present":false,"has_key":true`, 1),
		"count without entries":  strings.Replace(good, `"state":"read","count":0,"entries":[]`, `"state":"read","count":1,"entries":[]`, 1),
		"absent store entries":   strings.Replace(good, `"state":"read","count":0,"entries":[]`, `"state":"absent","count":1,"entries":[]`, 1),
		"candidate without name": strings.Replace(good, `"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false}]`, `"names_dc":false,"valid_now":true,"usage":"server_auth","managed":false}]`, 1),
		"unknown probe outcome":  strings.Replace(good, `"outcome":"certificate"`, `"outcome":"none"`, 1),
		"served, store unread":   strings.Replace(good, `"machine":{"state":"read","count":1,"candidates":[{"fingerprint":"`+fpA+`","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false}]}`, `"machine":{"state":"unavailable","count":0}`, 1),
		"pending phase":          strings.Replace(good, `"consent":true`, `"consent":true,"pending":{"mode":"first_activation","fingerprint":"`+fpB+`","phase":"done"}`, 1),
		"trailing data":          good + `{}`,
	} {
		if _, err := resultForLease(op, Report{Status: "ok", Result: json.RawMessage(bad)}, true); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// A machine store that could not be read carries neither served nor target facts.
	unread := `{"probe":{"outcome":"certificate","fingerprint":"` + fpA + `"},"ntds":{"state":"absent","count":0},"machine":{"state":"unavailable","count":0},"consent":false}`
	stored, err = resultFor(op, Report{Status: "ok", Result: json.RawMessage(unread)})
	if err != nil {
		t.Fatalf("unreadable machine store refused: %v", err)
	}
	if p, _ := ParsePreflightResult(stored, op); Assess(p, fpB).State != PreflightUnknown {
		t.Fatalf("an unreadable machine store was taken as evidence: %+v", Assess(p, fpB))
	}
	// initialize_binding reports nothing but an empty object.
	init := Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}
	if _, err := resultFor(init, Report{Status: "ok", Result: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := resultFor(init, Report{Status: "ok", Result: json.RawMessage(`{"fingerprint":"` + fpA + `"}`)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("initialize_binding reported a result")
	}
	why, err := resultFor(init, Report{Status: "failed", Result: json.RawMessage(`{"reason":"binding_ldaps_initialize_reverted"}`)})
	if err != nil || !strings.Contains(why, "binding_ldaps_initialize_reverted") {
		t.Fatalf("known initialization reason not kept: %s %v", why, err)
	}
	if err := reportedOperationFailure(InitializeBinding, why); err == nil || !strings.Contains(err.Error(), "read back") {
		t.Fatalf("a failed initialize_binding must be read back before anything else: %v", err)
	}
}

func TestBindingInitializationSupportAndFeature(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		h  Host
		ok bool
	}{
		{Host{WindowsPayloadVersion: "1.1.31", AgentUpdateSupported: true}, true},
		{Host{WindowsPayloadVersion: "1.2.0", AgentUpdateSupported: true}, true},
		{Host{WindowsPayloadVersion: "1.1.30", AgentUpdateSupported: true}, false},
		{Host{AgentUpdateSupported: true, AgentVersion: "1.1.31"}, false}, // payload not reported
		{Host{AgentVersion: "1.1.31+0123abcd"}, true},                     // scheduled-task worker
		{Host{AgentVersion: "1.1.30+0123abcd"}, false},
		{Host{AgentVersion: "garbage"}, false},
		{Host{}, false},
	} {
		if tc.h.SupportsBindingInitialization() != tc.ok {
			t.Errorf("%+v: want %v", tc.h, tc.ok)
		}
	}
	if (Lease{}).Features() != WorkerFeatures || (Lease{BindingInitialization: true}).Features() != WorkerFeatures+", binding-initialization" ||
		(Lease{CertificateDetails: true, BindingInitialization: true}).Features() != WorkerFeatures+", certificate-labels, service-catalogue, service-policy-names, service-exchange, exchange-plan, certificate-details, binding-initialization" {
		t.Fatal("features")
	}
	for code, settled := range map[string]bool{
		"binding_ldaps_store_empty": true, "binding_ldaps_initialize_pending": true, "binding_ldaps_dc_unavailable": false,
		"binding_ldaps_probe_unavailable": false, "binding_ldaps_store_unavailable": false, "lease_expired": false, "binding_ldaps_initialize_reverted": false,
		"binding_adfs_mode_unclear": true, "binding_adfs_record_missing": true, "binding_adfs_farm_differs": true, "binding_adfs_not_primary": true,
		"binding_adfs_farm_unreadable": false, "binding_adfs_node_differs": false, "binding_nps_record_missing": true, "binding_nps_differs": false,
	} {
		if SettledReadReason(code) != settled {
			t.Errorf("SettledReadReason(%s) != %v", code, settled)
		}
	}
}

func TestInitializationScopeFollowsTheReviewedIntent(t *testing.T) {
	t.Parallel()
	init := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeFirstActivation, Target: fpA}
	adopt := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeAdoptServed, Baseline: fpB, Target: fpB}
	job := func(i approval.BindingInitialization) engine.Job {
		return engine.Job{Params: map[string]string{"action": approval.ActionInitializeBinding, InitializationParam: i.Ref().ID, InitializationBindingParam: "bnd_ldaps"}}
	}
	h := identity{Host: Host{ID: "wrk_test", WindowsPayloadVersion: "1.1.31", AgentUpdateSupported: true}}
	bindings := []store.Binding{{ID: "bnd_ldaps", Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc.lab.example"}}}
	first := Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}
	sc, err := initializationScope(job(init), h, first, "crt", "ver", "cn", bindings)
	if err != nil || sc.Action != approval.ActionInitializeBinding || sc.Initialization != init || len(sc.Bindings) != 1 || sc.Bindings[0] != "bnd_ldaps" || !sc.RequireSingleUse {
		t.Fatalf("scope %+v: %v", sc, err)
	}
	pinBaseline := Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpB, Previous: str(fpB), Initialize: InitializeAdoptServed}
	if _, err := initializationScope(job(adopt), h, pinBaseline, "crt", "ver", "cn", bindings); err != nil {
		t.Fatalf("adopt pins the reviewed baseline: %v", err)
	}
	other := ldaps()
	other.Params["dc_fqdn"] = "dc2.lab.example"
	for name, tc := range map[string]struct {
		j  engine.Job
		h  identity
		op Operation
		b  []store.Binding
	}{
		"mode differs":       {job(adopt), h, first, bindings},
		"adopt another leaf": {job(adopt), h, Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(fpA), Initialize: InitializeAdoptServed}, bindings},
		"other leaf":         {job(init), h, Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpC, Previous: str(""), Initialize: InitializeFirstActivation}, bindings},
		"other place":        {job(init), h, Operation{Kind: InitializeBinding, Binding: other, Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}, bindings},
		"binding not paired": {job(init), h, first, nil},
		"old agent":          {job(init), identity{Host: Host{ID: "wrk_test", WindowsPayloadVersion: "1.1.30", AgentUpdateSupported: true}}, first, bindings},
		"no intent":          {engine.Job{Params: map[string]string{"action": approval.ActionInitializeBinding, InitializationBindingParam: "bnd_ldaps"}}, h, first, bindings},
	} {
		if _, err := initializationScope(tc.j, tc.h, tc.op, "crt", "ver", "cn", tc.b); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func supportingHost(t *testing.T, c *Channel, version string) {
	t.Helper()
	if _, err := c.DB.SQL().Exec(`UPDATE worker_hosts SET agent_update_supported=1,windows_payload_version=?,agent_version='1.0.0'`, version); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.SQL().Exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms)
		VALUES('bnd_ldaps','cn_test','con_test','crt_test','ldaps','{"dc_fqdn":"dc.lab.example"}',0)`); err != nil {
		t.Fatal(err)
	}
}

func TestPreflightJobLeasesReportsAndReadsBack(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	ctx := t.Context()
	supportingHost(t, c, "1.1.31")
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Concurrency = 1
	eng.Register(PreflightJobKind, c.PreflightHandler())
	if _, _, err := c.SubmitPreflight(ctx, eng, p.id, Binding{Kind: "iis", Params: map[string]string{}}, "", "admin", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a preflight of another kind: %v", err)
	}
	if _, _, err := c.SubmitPreflight(ctx, eng, p.id, Binding{Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "other.lab.example"}}, "", "admin", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a preflight of a binding that is not paired: %v", err)
	}
	if _, _, err := c.SubmitPreflight(ctx, eng, p.id, *ldaps(), fpA, "admin", "first"); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	poll := AgentPoll{Supported: true, WindowsPayloadVersion: "1.1.31"}
	lease, err := c.PollBinary(ctx, p, "1.0.0", "", poll)
	if err != nil || lease.Operation.Kind != PreflightBinding || !lease.BindingInitialization || !strings.HasSuffix(lease.Features(), ", ldaps-served-names, binding-initialization") {
		t.Fatalf("preflight lease %+v: %v", lease, err)
	}
	if wire, _ := json.Marshal(lease.Operation); string(wire) != `{"kind":"preflight_binding","fingerprint":"`+fpA+`","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}}` {
		t.Fatalf("preflight on the wire: %s", wire)
	}
	body := `{"probe":{"outcome":"certificate","fingerprint":"` + fpA + `"},"ntds":{"state":"absent","count":0},` +
		`"machine":{"state":"read","count":1,"candidates":[{"fingerprint":"` + fpA + `","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false}]},` +
		`"served":{"fingerprint":"` + fpA + `","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false},` +
		`"target":{"fingerprint":"` + fpA + `","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false},"consent":false}`
	if err := c.Report(ctx, p, Report{ID: lease.ID, Lease: lease.Lease, Status: "ok", Result: json.RawMessage(body)}); err != nil {
		t.Fatal(err)
	}
	var observations int
	if err := c.DB.SQL().QueryRow(`SELECT count(*) FROM worker_observations`).Scan(&observations); err != nil || observations != 0 {
		t.Fatalf("a preflight is not a binding read: %d %v", observations, err)
	}
	rec, err := ReadPreflight(ctx, c.DB.SQL(), lease.ID)
	if err != nil || rec.HostID != p.id || rec.Target != fpA || rec.Superseded || rec.Assessment.State != PreflightAdoptServed ||
		rec.Assessment.Baseline != fpA || rec.Assessment.NeedsImport || rec.Assessment.LocalConsent || rec.OfferedAt.After(clk.Now()) {
		t.Fatalf("read back %+v: %v", rec, err)
	}
	e, err := c.Preflight(ctx, c.DB.SQL(), lease.ID)
	if err != nil || e.HostID != p.id || e.Kind != LDAPSBinding || e.Params["dc_fqdn"] != "dc.lab.example" || e.Target != fpA ||
		e.Mode != InitializeAdoptServed || e.Baseline != fpA || e.ObservedAt.IsZero() || e.Superseded {
		t.Fatalf("evidence %+v: %v", e, err)
	}
	if _, err := c.Preflight(ctx, c.DB.SQL(), "wop_missing"); !errors.Is(err, approval.ErrNoPreflight) {
		t.Fatalf("missing evidence: %v", err)
	}
	// The preflight job finishes before another preflight of the host runs.
	clk.Advance(5 * time.Second)
	if err := eng.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPreflight(ctx, c.DB.SQL(), "wop_missing"); !errors.Is(err, ErrPreflightNotFound) {
		t.Fatal(err)
	}
	// A later preflight of the same binding supersedes it once leased.
	if _, _, err := c.SubmitPreflight(ctx, eng, p.id, *ldaps(), "", "admin", "again"); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	again, err := c.PollBinary(ctx, p, "1.0.0", "", poll)
	if err != nil || again.Operation.Kind != PreflightBinding {
		t.Fatalf("second preflight %+v: %v", again, err)
	}
	if rec, err := ReadPreflight(ctx, c.DB.SQL(), lease.ID); err != nil || !rec.Superseded {
		t.Fatalf("not superseded: %+v %v", rec, err)
	}
}

func TestPreflightIsNotOfferedToAnOlderAgent(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	ctx := t.Context()
	supportingHost(t, c, "1.1.30")
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Concurrency = 1
	eng.Register(PreflightJobKind, c.PreflightHandler())
	if _, _, err := c.SubmitPreflight(ctx, eng, p.id, *ldaps(), "", "admin", "x"); !errors.Is(err, ErrInitializationUnsupported) {
		t.Fatalf("older agent: %v", err)
	}
	// The agent was current when the preflight was offered and older when it polls.
	if _, err := c.DB.SQL().Exec(`UPDATE worker_hosts SET windows_payload_version='1.1.31'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.SubmitPreflight(ctx, eng, p.id, *ldaps(), "", "admin", "x"); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	lease, err := c.PollBinary(ctx, p, "1.0.0", "", AgentPoll{Supported: true, WindowsPayloadVersion: "1.1.30"})
	if err != nil || lease.ID != "" || lease.BindingInitialization {
		t.Fatalf("older agent leased %+v: %v", lease, err)
	}
	var state string
	if err := c.DB.SQL().QueryRow(`SELECT state FROM worker_operations WHERE json_extract(operation,'$.kind')='preflight_binding'`).Scan(&state); err != nil || state != "unknown" {
		t.Fatalf("offer not withdrawn: %s %v", state, err)
	}
}

func TestInitializeBindingNeedsItsOwnJob(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	ctx := t.Context()
	supportingHost(t, c, "1.1.31")
	op := Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}
	// job_test is an ordinary delivery: no single-use first-setup action.
	_, err := c.call(ctx, "con_test", op, engine.ExternalCall{JobID: "job_test", Step: "bind", Attempt: 1, Index: 1})
	if err == nil || !strings.Contains(err.Error(), "approved binding") {
		t.Fatalf("an ordinary delivery offered initialize_binding: %v", err)
	}
	pre := Operation{Kind: PreflightBinding, Binding: ldaps()}
	if _, err := c.call(ctx, "con_test", pre, engine.ExternalCall{JobID: "job_test", Step: "read", Attempt: 1, Index: 1}); err == nil {
		t.Fatal("a delivery offered a preflight")
	}
	var offered int
	if err := c.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations`).Scan(&offered); err != nil || offered != 0 {
		t.Fatalf("offered %d: %v", offered, err)
	}
	// An inspection-only host is never given initialize_binding, whatever the job.
	if _, err := c.DB.SQL().Exec(`UPDATE worker_hosts SET mode='inspect'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.SQL().Exec(`UPDATE jobs SET params=json_object('action',?) WHERE id='job_test'`, approval.ActionInitializeBinding); err != nil {
		t.Fatal(err)
	}
	var parked *engine.Parked
	if _, err := c.call(ctx, "con_test", op, engine.ExternalCall{JobID: "job_test", Step: "init", Attempt: 1, Index: 1}); !errors.As(err, &parked) {
		t.Fatalf("inspect-only host: %v", err)
	}
}

func TestAddressAllowedWrapsTheReviewedPredicate(t *testing.T) {
	t.Parallel()
	c := &Channel{}
	h := Host{Environment: store.EnvLab, Address: "192.0.2.10"}
	if !c.AddressAllowed(h) {
		t.Fatal("no address policy allows every address, as addressAllowed does")
	}
	c.CheckAddress = func(env, address string) error {
		if env == store.EnvLab && address == "192.0.2.10" {
			return nil
		}
		return ErrSource
	}
	if !c.AddressAllowed(h) || c.AddressAllowed(Host{Environment: store.EnvLab, Address: "198.51.100.1"}) {
		t.Fatal("environment networks")
	}
	// Without the source rule the channel cannot apply the environment's other
	// rules to a reviewed address, so the association alone admits nothing.
	reviewed := Host{Environment: store.EnvLab, Address: "203.0.113.5", ReviewedAddress: "203.0.113.5"}
	if c.AddressAllowed(reviewed) {
		t.Fatal("a reviewed address passed on the association alone")
	}
	// With it, the channel applies exactly that rule with the host's three facts.
	var asked [][3]string
	c.CheckSource = func(env, address, reviewed string) error {
		asked = append(asked, [3]string{env, address, reviewed})
		if address == "203.0.113.5" && reviewed == address {
			return nil
		}
		return ErrSource
	}
	if !c.AddressAllowed(reviewed) || c.AddressAllowed(Host{Environment: store.EnvLab, Address: "203.0.113.5", ReviewedAddress: "203.0.113.6"}) ||
		c.AddressAllowed(h) {
		t.Fatal("the source rule was not applied as given")
	}
	if len(asked) != 3 || asked[0] != [3]string{store.EnvLab, "203.0.113.5", "203.0.113.5"} {
		t.Fatalf("source rule asked %v", asked)
	}
	for _, h := range []Host{h, reviewed, {Address: "198.51.100.1"}} {
		if c.AddressAllowed(h) != c.addressAllowed(h) {
			t.Fatalf("wrapper differs for %+v", h)
		}
	}
}
