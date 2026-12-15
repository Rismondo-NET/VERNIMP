package workerchan

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Under the single-use approval of a first setup the channel admits only that
// setup's own operations at its one place: the pin itself, the preflight of the
// place for the approved target and, for a first activation, the import of the
// approved target and the inventory that reads back exactly that import. An
// ordinary bind, a removal, read_binding or any other inventory is never one of
// them, even for the same leaf.
func TestInitializationScopeAdmitsOnlyThePlacesOwnOperations(t *testing.T) {
	t.Parallel()
	first := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeFirstActivation, Target: fpA}
	adopt := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeAdoptServed, Baseline: fpB, Target: fpB}
	job := func(i approval.BindingInitialization) engine.Job {
		return engine.Job{Params: map[string]string{"action": approval.ActionInitializeBinding, InitializationParam: i.Ref().ID, InitializationBindingParam: "bnd_ldaps"}}
	}
	h := identity{Host: Host{ID: "wrk_test", WindowsPayloadVersion: "1.1.31", AgentUpdateSupported: true}}
	bindings := []store.Binding{{ID: "bnd_ldaps", Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc.lab.example"}}}
	other := ldaps()
	other.Params["dc_fqdn"] = "dc2.lab.example"
	iis := &Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": ""}}
	type tc struct {
		init approval.BindingInitialization
		op   Operation
	}
	for name, c := range map[string]tc{
		"read-back of the import":       {first, Operation{Kind: Inventory, Fingerprint: fpA}},
		"preflight of the place":        {adopt, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpB}},
		"import of a first activation":  {first, Operation{Kind: ImportPFX, Fingerprint: fpA}},
		"the pin of a first activation": {first, Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}},
		"the pin of an adoption":        {adopt, Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpB, Previous: str(fpB), Initialize: InitializeAdoptServed}},
	} {
		if _, err := initializationScope(job(c.init), h, c.op, "crt", "ver", "cn", bindings); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]tc{
		"bind of the target":           {first, Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fpA, Previous: str("")}},
		"bind of the baseline over it": {adopt, Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fpB, Previous: str(fpB)}},
		"bind of another leaf":         {adopt, Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fpC, Previous: str(fpB)}},
		"removal":                      {first, Operation{Kind: RemoveOld, Fingerprint: fpC}},
		"read of the place":            {first, Operation{Kind: ReadBinding, Binding: ldaps()}},
		"read of the place (adopt)":    {adopt, Operation{Kind: ReadBinding, Binding: ldaps()}},
		"read of another place":        {first, Operation{Kind: ReadBinding, Binding: other}},
		"inventory with the place":     {first, Operation{Kind: Inventory, Fingerprint: fpA, Bindings: []Binding{*ldaps()}}},
		"inventory without a leaf":     {first, Operation{Kind: Inventory}},
		"inventory of the baseline":    {adopt, Operation{Kind: Inventory, Fingerprint: fpB}},
		"inventory under an adoption":  {adopt, Operation{Kind: Inventory, Fingerprint: fpA}},
		"read of another kind":         {first, Operation{Kind: ReadBinding, Binding: iis}},
		"inventory of another leaf":    {first, Operation{Kind: Inventory, Fingerprint: fpC}},
		"inventory of another place":   {first, Operation{Kind: Inventory, Fingerprint: fpA, Bindings: []Binding{*ldaps(), *other}}},
		"import under an adoption":     {adopt, Operation{Kind: ImportPFX, Fingerprint: fpB}},
		"import of another leaf":       {first, Operation{Kind: ImportPFX, Fingerprint: fpC}},
		"preflight for another target": {first, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpC}},
		"preflight of another place":   {first, Operation{Kind: PreflightBinding, Binding: other, Fingerprint: fpA}},
		"the pin without a baseline":   {adopt, Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpB, Previous: nil, Initialize: InitializeAdoptServed}},
		"the pin of another place":     {adopt, Operation{Kind: InitializeBinding, Binding: other, Fingerprint: fpB, Previous: str(fpB), Initialize: InitializeAdoptServed}},
		"an unknown kind":              {first, Operation{Kind: "certificate_details", Fingerprint: fpA}},
	} {
		if _, err := initializationScope(job(c.init), h, c.op, "crt", "ver", "cn", bindings); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A leaf whose subject common name alone names the controller is a candidate
// Windows could select, and is reported as such; it is never pinnable, and a
// first activation is refused while one is in the machine store.
func TestCommonNameOnlyLeafIsACandidateNeverAPin(t *testing.T) {
	t.Parallel()
	cn := LeafFacts{Fingerprint: fpC, Present: true, HasKey: true, KeyUsable: true, CNNamesDC: true, ValidNow: true, Usage: UsageServerAuth}
	if !cn.valid() || !cn.candidate() || cn.pinnable() {
		t.Fatalf("cn-only leaf: valid %v candidate %v pinnable %v", cn.valid(), cn.candidate(), cn.pinnable())
	}
	both := cn
	both.NamesDC = true
	if both.valid() {
		t.Fatal("cn_names_dc is sent only where names_dc is false")
	}
	gone := LeafFacts{Fingerprint: fpC, CNNamesDC: true}
	if gone.valid() {
		t.Fatal("an absent leaf names nothing")
	}
	p := PreflightResult{Probe: LDAPSProbe{Outcome: ProbeClosedWithoutCertificate}, NTDS: NTDSStoreFacts{State: StoreRead},
		Machine: MachineStoreFacts{State: StoreRead, Count: 1, Candidates: []LeafFacts{cn}}, Target: leaf(fpA, true)}
	if !p.valid(Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpA}) {
		t.Fatal("a preflight with a cn-only candidate is a valid report")
	}
	if a := Assess(p, fpA); a.State != PreflightRefused || a.Reason != ReasonCandidatesPresent {
		t.Fatalf("first activation with a cn-only candidate: %+v", a)
	}
	// The wire: the field only where it is true, and the strict decoder takes it.
	raw, _ := json.Marshal(cn)
	var back LeafFacts
	if err := json.Unmarshal(raw, &back); err != nil || back != cn {
		t.Fatalf("round trip %s: %+v %v", raw, back, err)
	}
	strict, _ := json.Marshal(*leaf(fpA, true))
	if containsKey(strict, "cn_names_dc") {
		t.Fatalf("cn_names_dc sent for a strictly named leaf: %s", strict)
	}
	body, _ := json.Marshal(p)
	if _, err := ParsePreflightResult(string(body), Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpA}); err != nil {
		t.Fatalf("the strict decoder refuses a cn-only candidate: %v", err)
	}
}

func containsKey(raw []byte, key string) bool {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	_, ok := m[key]
	return ok
}

// The undo of a first setup that could not show the place back as before is
// its own reason, with "changed" or "unknown" as its only details.
func TestReturnUnprovenCarriesOnlyItsPlaceWord(t *testing.T) {
	t.Parallel()
	op := Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fpA, Previous: str(""), Initialize: InitializeFirstActivation}
	for _, detail := range []string{"changed", "unknown"} {
		want := `{"reason":"binding_ldaps_initialize_return_unproven","detail":"` + detail + `"}`
		if got, err := failedReport(op, want); err != nil || got != want {
			t.Errorf("%s: %q %v", detail, got, err)
		}
	}
	for _, detail := range []string{"returned", "Changed", "changed:x", ""} {
		got, err := failedReport(op, `{"reason":"binding_ldaps_initialize_return_unproven","detail":"`+detail+`"}`)
		if err == nil && got != `{"reason":"binding_ldaps_initialize_return_unproven"}` {
			t.Errorf("%q kept: %s", detail, got)
		}
	}
}

// No agent update is offered while the host's own reports leave a first LDAPS
// setup possibly open: the agent would refuse the download, and the offer
// would come back on every idle poll. A preflight that shows none open, or an
// initialize_binding that was reported done or closed, lets it through again.
func TestAgentUpdateWaitsForAnOpenFirstSetup(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	installAgentFixture(t, c)
	ctx := t.Context()
	n := 0
	add := func(kind, state, status, result string) {
		t.Helper()
		n++
		op, _ := json.Marshal(Operation{Kind: kind, Binding: ldaps(), Fingerprint: fpA})
		if _, err := c.DB.SQL().Exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
			VALUES(?,?,?,'job_test','dep_test',?,?,0,'wls_x',0,?,?)`, "wop_ldaps"+string(rune('a'+n)), "key"+string(rune('a'+n)), p.id, state, string(op), status, result); err != nil {
			t.Fatal(err)
		}
	}
	mayBeOpen := func() bool {
		t.Helper()
		open, err := ldapsSetupMayBeOpen(ctx, c.DB.SQL(), p.id)
		if err != nil {
			t.Fatal(err)
		}
		return open
	}
	if mayBeOpen() {
		t.Fatal("a host without any first setup")
	}
	pending := `{"probe":{"outcome":"unknown"},"ntds":{"state":"read","count":0},"machine":{"state":"read","count":0},"pending":{"mode":"first_activation","fingerprint":"` + fpA + `","phase":"intent"},"consent":true}`
	clear := `{"probe":{"outcome":"unknown"},"ntds":{"state":"read","count":0},"machine":{"state":"read","count":0},"consent":true}`
	steps := []struct {
		kind, state, status, result string
		open                        bool
	}{
		{InitializeBinding, "unknown", "", "", true},
		{PreflightBinding, "reported", "failed", `{"reason":"binding_ldaps_store_unavailable"}`, true}, // says nothing
		{PreflightBinding, "reported", "ok", pending, true},
		{PreflightBinding, "reported", "ok", clear, false},
		{InitializeBinding, "reported", "failed", `{"reason":"binding_ldaps_initialize_recovery_unproven"}`, true},
		{InitializeBinding, "reported", "failed", `{"reason":"worker_role_consent_required"}`, true}, // refused before it looked
		{InitializeBinding, "reported", "failed", `{"reason":"binding_ldaps_initialize_return_unproven","detail":"changed"}`, false},
		{InitializeBinding, "reported", "failed", `{"reason":"binding_ldaps_initialize_pending"}`, true},
		{InitializeBinding, "reported", "ok", `{}`, false},
		{InitializeBinding, "leased", "", "", true},
	}
	for i, s := range steps {
		add(s.kind, s.state, s.status, s.result)
		if got := mayBeOpen(); got != s.open {
			t.Fatalf("step %d (%s %s %s): open %v, want %v", i, s.kind, s.state, s.result, got, s.open)
		}
	}
	// Any number of inconclusive reads or early refusals can separate an
	// update from the operation that may have left a setup open.
	for range 40 {
		add(PreflightBinding, "reported", "failed", `{"reason":"binding_ldaps_store_unavailable"}`)
		add(InitializeBinding, "reported", "failed", `{"reason":"worker_role_consent_required"}`)
	}
	if !mayBeOpen() {
		t.Fatal("inconclusive reports hid an unfinished setup")
	}
	// The offer itself: queued, never leased while the setup may be open.
	if _, err := c.DB.SQL().Exec(`UPDATE worker_operations SET state='unknown',expires_ms=0 WHERE state='leased'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := queueApprovedAgentFixture(t, c, "operator", p.id); err != nil {
		t.Fatal(err)
	}
	if l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil || l.Operation.Kind == AgentUpdate {
		t.Fatalf("an agent update was offered over an open first setup: %+v %v", l.Operation, err)
	}
	add(PreflightBinding, "reported", "ok", clear)
	if l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil || l.Operation.Kind != AgentUpdate {
		t.Fatalf("the update stays queued after a preflight shows no open setup: %+v %v", l.Operation, err)
	}
}
