package panos

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/panosdouble"
)

func TestPANOSRefusesUnusableIdentity(t *testing.T) {
	d, target, _ := testFirewall(t)
	a := New()
	for _, tt := range []struct {
		name   string
		faults panosdouble.Faults
		kind   remote.Kind
	}{
		{"unknown serial", panosdouble.Faults{Serial: "UnKnOwN"}, remote.Terminal},
		{"zero serial", panosdouble.Faults{Serial: "0000000000"}, remote.Terminal},
		{"empty serial", panosdouble.Faults{NoSerial: true}, remote.Terminal},
		{"serial outside allowlist", panosdouble.Faults{Serial: "PA123?"}, remote.Terminal},
		{"non-firewall model", panosdouble.Faults{BadModel: true}, remote.Terminal},
		{"HTTP forbidden", panosdouble.Faults{RefuseAuth: true}, remote.Unauthorized},
		{"body code 403", panosdouble.Faults{AuthBodyCode: 403}, remote.Unauthorized},
		{"body code 16", panosdouble.Faults{AuthBodyCode: 16}, remote.Unauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d.SetFaults(tt.faults)
			id, err := a.Identity(t.Context(), target)
			if id != "" || remote.KindOf(err) != tt.kind {
				t.Fatalf("identity = %q, error = %v", id, err)
			}
		})
	}
}

func TestPANOSNonCommitJobDoesNotInvalidateCommitIntent(t *testing.T) {
	a, d, target, b, change := stageAndBindPortal(t)
	ctx := t.Context()
	var err error
	change.ApplyEvidence, err = a.CaptureApply(ctx, target, b, change)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(panosdouble.Faults{ContentJob: true})
	if err := a.Apply(ctx, target, b, change); err != nil || d.Count("commit") != 1 {
		t.Fatalf("commit after unrelated content job = %v, commits = %d", err, d.Count("commit"))
	}
}

func TestPANOSRestartAgainRechecksFailedAndRunningCommits(t *testing.T) {
	for _, running := range []bool{false, true} {
		name := "failed"
		if running {
			name = "running"
		}
		t.Run(name, func(t *testing.T) {
			a, d, target, b, change := stageAndBindPortal(t)
			ctx := t.Context()
			var err error
			change.ApplyEvidence, err = a.CaptureApply(ctx, target, b, change)
			if err != nil {
				t.Fatal(err)
			}
			d.SetFaults(panosdouble.Faults{FailedJob: !running, HoldJob: running})
			if err := a.Apply(ctx, target, b, change); err == nil || d.Count("commit") != 1 {
				t.Fatalf("first apply = %v, commits = %d", err, d.Count("commit"))
			}
			done, err := a.Applied(ctx, target, b, change)
			if running {
				if done || remote.KindOf(err) != remote.Retryable {
					t.Fatalf("running apply = %t, %v", done, err)
				}
			} else {
				why := cause.Of(err)
				if done || why.Code != "panos_commit_failed" || why.Evidence["commitJobId"] != uint64(1) ||
					!strings.Contains(cause.Sentence(why, false), "Inspect the firewall job") {
					t.Fatalf("failed apply detail = %t, %v, %+v", done, err, why)
				}
				d.SetFaults(panosdouble.Faults{})
			}
			change.ApplyEvidence = nil
			if done, err := a.Applied(ctx, target, b, change); err != nil || done {
				t.Fatalf("after superseding the intent = %t, %v", done, err)
			}
			change.ApplyEvidence, err = a.CaptureApply(ctx, target, b, change)
			if running {
				if cause.Of(err).Code != cause.PANOSCommitBusy || d.Count("commit") != 1 {
					t.Fatalf("capture while running = %v, commits = %d", err, d.Count("commit"))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(ctx, target, b, change); err != nil || d.Count("commit") != 2 {
				t.Fatalf("authorized restart = %v, commits = %d", err, d.Count("commit"))
			}
			if done, err := a.Applied(ctx, target, b, change); err != nil || !done {
				t.Fatalf("new intent read-back = %t, %v", done, err)
			}
		})
	}
}

func TestPANOSUnresolvedHTTPSManagementInterfaceRefusesPlan(t *testing.T) {
	for _, mode := range []string{"object", "object-dedicated", "dhcp", "dhcp-mixed", "invalid-prefix", "nat"} {
		t.Run(mode, func(t *testing.T) {
			d, target, r := testFirewall(t)
			d.SetFaults(panosdouble.Faults{ManagementAddressMode: mode})
			b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
			_, err := New().Plan(t.Context(), target, r, []adapters.Binding{b})
			why := cause.Of(err)
			if why.Code != "panos_management_address_unresolved" || why.Evidence["interface"] != "ethernet1/1" ||
				d.Count("import")+d.Count("edit")+d.Count("commit") != 0 {
				t.Fatalf("unresolved management address = %v, cause = %+v", err, why)
			}
		})
	}
}

func TestPANOSDedicatedManagementAddressAllowsDifferentInterfaceAddress(t *testing.T) {
	d, target, r := testFirewall(t)
	d.SetFaults(panosdouble.Faults{ManagementAddressMode: "dedicated"})
	b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
	if _, err := New().Plan(t.Context(), target, r, []adapters.Binding{b}); err != nil {
		t.Fatal(err)
	}
}

func stageAndBindPortal(t *testing.T) (*Adapter, *panosdouble.Double, adapters.Target, adapters.Binding, adapters.Change) {
	t.Helper()
	d, target, r := testFirewall(t)
	a, ctx := New(), t.Context()
	b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
	plan, err := a.Plan(ctx, target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(ctx, target, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	c := adapters.Change{From: plan.Places[0].Replaces, To: plan.ObjectName}
	if err := a.Bind(ctx, target, b, c); err != nil {
		t.Fatal(err)
	}
	return a, d, target, b, c
}

func TestPANOSCommitFaults(t *testing.T) {
	for _, tt := range []struct {
		name   string
		faults panosdouble.Faults
		kind   remote.Kind
		code   string
		count  int
	}{
		{"failed job", panosdouble.Faults{FailedJob: true}, remote.Conflict, "", 1},
		{"late running job", panosdouble.Faults{RunningJob: true}, remote.RateLimited, cause.PANOSCommitBusy, 0},
		{"nested commit lock", panosdouble.Faults{NestedLock: true}, remote.RateLimited, cause.PANOSCommitBusy, 1},
		{"wrong running keypair", panosdouble.Faults{RunningWrongLeaf: true}, remote.Unknown, "", 1},
		{"own lock", panosdouble.Faults{OwnLock: true}, remote.Unknown, "", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, d, target, b, c := stageAndBindPortal(t)
			if tt.faults.OwnLock {
				d.SetFaults(tt.faults)
			}
			var err error
			c.ApplyEvidence, err = a.CaptureApply(t.Context(), target, b, c)
			if err != nil {
				t.Fatal(err)
			}
			d.SetFaults(tt.faults)
			err = a.Apply(t.Context(), target, b, c)
			if (err == nil) != tt.faults.OwnLock || remote.KindOf(err) != tt.kind ||
				tt.code != "" && cause.Of(err).Code != tt.code || d.Count("commit") != tt.count {
				t.Fatalf("apply error = %v, commit calls = %d", err, d.Count("commit"))
			}
		})
	}
}

func TestPANOSUnknownCommitReconcilesOnlyOneNewJob(t *testing.T) {
	a, d, target, b, c := stageAndBindPortal(t)
	ctx := t.Context()
	d.SetFaults(panosdouble.Faults{Busy: true})
	if _, err := a.CaptureApply(ctx, target, b, c); cause.Of(err).Code != cause.PANOSCommitBusy || d.Count("commit") != 0 {
		t.Fatalf("capture under another administrator's commit lock = %v", err)
	}
	d.SetFaults(panosdouble.Faults{RunningJob: true})
	if _, err := a.CaptureApply(ctx, target, b, c); cause.Of(err).Code != cause.PANOSCommitBusy {
		t.Fatalf("capture running commit = %v", err)
	}
	d.SetFaults(panosdouble.Faults{})
	var err error
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	before := target.Now()
	d.SetFaults(panosdouble.Faults{HoldJob: true})
	err = a.Apply(ctx, target, b, c)
	if err == nil || remote.KindOf(err) != remote.Unknown || target.Now().Sub(before) != 120*time.Second || d.Count("commit") != 1 {
		t.Fatalf("polling stopped at %v with %v, commit calls = %d", target.Now().Sub(before), err, d.Count("commit"))
	}
	if done, err := a.Applied(ctx, target, b, c); done || remote.KindOf(err) != remote.Retryable {
		t.Fatalf("running job read-back = %v, %v", done, err)
	}
	if err := a.Apply(ctx, target, b, c); cause.Of(err).Code != cause.PANOSCommitBusy || d.Count("commit") != 1 {
		t.Fatalf("repeated apply = %v, commit calls = %d", err, d.Count("commit"))
	}
	d.SetFaults(panosdouble.Faults{MultipleJobs: true})
	if done, err := a.Applied(ctx, target, b, c); done || remote.KindOf(err) != remote.Conflict {
		t.Fatalf("ambiguous job read-back = %v, %v", done, err)
	}
}

func TestPANOSRejectsNonNewCommitJobID(t *testing.T) {
	a, d, target, b, c := stageAndBindPortal(t)
	ctx := t.Context()
	var err error
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, target, b, c); err != nil {
		t.Fatal(err)
	}
	c = adapters.Change{From: c.To, To: c.From}
	if err := a.Bind(ctx, target, b, c); err != nil {
		t.Fatal(err)
	}
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(panosdouble.Faults{StaleJobID: true})
	err = a.Apply(ctx, target, b, c)
	if err == nil || err.Error() != "unknown: PAN-OS did not return a new commit job ID" || d.Count("commit") != 2 {
		t.Fatalf("stale commit reply = %v, calls = %d", err, d.Count("commit"))
	}
}

func TestPANOSApplyRejectsMismatchedFingerprintEvidence(t *testing.T) {
	a, d, target, b, c := stageAndBindPortal(t)
	ctx := t.Context()
	raw, err := a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	var proof evidence
	if err := json.Unmarshal(raw, &proof); err != nil {
		t.Fatal(err)
	}
	proof.Fingerprint = d.FactoryFP
	c.ApplyEvidence, err = json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, target, b, c); remote.KindOf(err) != remote.Conflict || d.Count("commit") != 0 {
		t.Fatalf("mismatched evidence was used: %v", err)
	}
}

func TestPANOSApplyRefusesJournalDriftAfterCapture(t *testing.T) {
	a, d, target, b, c := stageAndBindPortal(t)
	ctx := t.Context()
	var err error
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := locate(b)
	d.SetJournalEntry(l.entry+"/protocol-settings", "alice", "alice")
	expectScopeRefusal(t, d, a.Apply(ctx, target, b, c), 1, 1)
}

func TestPANOSApplyDoesNotAcceptCandidateWhenRunningDiffers(t *testing.T) {
	a, d, target, b, c := stageAndBindPortal(t)
	ctx := t.Context()
	var err error
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(panosdouble.Faults{PartialCommit: true, ClearPartialJournal: true})
	if err := a.Apply(ctx, target, b, c); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("candidate mistaken for running configuration: %v", err)
	}
}

func TestPANOSApplyDoesNotConfirmWhileSiblingIsPending(t *testing.T) {
	a, d, target, portal, c := stageAndBindPortal(t)
	ctx := t.Context()
	gateway := binding(KindTLSProfile, map[string]string{"name": panosdouble.Gateway})
	if err := a.Bind(ctx, target, gateway, c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReadBack(ctx, target, c.To, []adapters.Binding{portal, gateway}); err != nil {
		t.Fatal(err)
	}
	var err error
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, gateway, c)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(panosdouble.Faults{PartialSibling: true})
	if err := a.Apply(ctx, target, gateway, c); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("one running profile confirmed a partial cohort: %v", err)
	}
}

func TestPANOSPlanRefusesMalformedJournalAndPendingAssignments(t *testing.T) {
	d, target, req := testFirewall(t)
	a, ctx := New(), t.Context()
	b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
	for _, faults := range []panosdouble.Faults{{InvalidJournal: true}, {JournalError: true}, {ForeignCandidate: true}} {
		d.SetFaults(faults)
		_, err := a.Plan(ctx, target, req, []adapters.Binding{b})
		expectScopeRefusal(t, d, err, 0, 0)
	}
	d.SetFaults(panosdouble.Faults{DriftManagement: true})
	_, err := a.Plan(ctx, target, req, []adapters.Binding{b})
	if remote.KindOf(err) != remote.Conflict {
		t.Fatalf("management assignment drift = %v", err)
	}
	d.SetFaults(panosdouble.Faults{})
	l, _ := locate(b)
	if err := d.AddCertificate("other", req.Bundle, req.Key, false); err != nil {
		t.Fatal(err)
	}
	d.SetCandidate(l.entry+l.field, "other")
	_, err = a.Plan(ctx, target, req, []adapters.Binding{b})
	if err == nil || err.Error() != "conflict: PAN-OS binding is missing or has pending changes" ||
		d.Count("import")+d.Count("edit")+d.Count("commit") != 0 {
		t.Fatalf("pending selector = %v", err)
	}
}

func TestPANOSBindRequiresMatchingPrivateKeypairAndSelections(t *testing.T) {
	for _, reason := range []string{"missing-private-key", "fingerprint", "pending-selection"} {
		t.Run(reason, func(t *testing.T) {
			d, target, r := testFirewall(t)
			a, ctx := New(), t.Context()
			b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
			name, _ := objectName(r)
			switch reason {
			case "missing-private-key":
				if err := a.Import(ctx, target, r, name); err != nil {
					t.Fatal(err)
				}
				d.RemoveKey(name)
			case "fingerprint":
				d.OccupyCertificateName(name)
			case "pending-selection":
				if err := a.Import(ctx, target, r, name); err != nil {
					t.Fatal(err)
				}
				l, _ := locate(b)
				d.SetCandidate(l.entry+l.field, "changed")
			}
			from := panosdouble.Factory
			if reason == "pending-selection" {
				from = "changed"
			}
			err := a.Bind(ctx, target, b, adapters.Change{From: from, To: name})
			if remote.KindOf(err) != remote.Conflict || d.Count("edit")+d.Count("commit") != 0 {
				t.Fatalf("unexpected bind: %v", err)
			}
		})
	}
}

func TestPANOSReusesOwnedNamesAndDoesNotReplaceForeignDuplicates(t *testing.T) {
	for _, policy := range []string{"reuse", "allow", "refuse", "replace"} {
		t.Run(policy, func(t *testing.T) {
			d, target, r := testFirewall(t)
			a, ctx := New(), t.Context()
			other := "foreign"
			desired, _ := objectName(r)
			if policy == "reuse" {
				other = "vernimp-" + r.Fingerprint[:24]
				desired = other
			}
			if err := d.AddCertificate(other, r.Bundle, r.Key, true); err != nil {
				t.Fatal(err)
			}
			d.SetFaults(panosdouble.Faults{DuplicatePolicy: policy})
			name, err := a.Stage(ctx, target, r)
			if err != nil || name != desired {
				t.Fatalf("stage = %q, %v", name, err)
			}
			err = a.Import(ctx, target, r, name)
			allowed := policy == "reuse" || policy == "allow"
			if (err == nil) != allowed || !allowed && cause.Of(err).Code != cause.PANOSDuplicateLeaf {
				t.Fatalf("duplicate handling returned %v", err)
			}
			wantCount := 1
			if policy == "reuse" {
				wantCount = 0
			}
			st, err := a.ReadBack(ctx, target, name, nil)
			if err != nil || st.ObjectExists != allowed || d.RunningProfile(panosdouble.Portal) != other || d.Count("import") != wantCount {
				t.Fatalf("unexpected duplicate read-back %+v, %v", st, err)
			}
		})
	}
}

func TestPANOSIssuingChainReadBack(t *testing.T) {
	for _, separate := range []bool{false, true} {
		t.Run(map[bool]string{false: "bundled", true: "separate"}[separate], func(t *testing.T) {
			d, target, r := testFirewall(t)
			a, ctx := New(), t.Context()
			leafKey, err := pki.ParsePKCS8(r.Key)
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := pki.GenerateKey(pki.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			issuer := &x509.Certificate{SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "PAN-OS test issuer"},
				NotBefore: r.Bundle.Leaf.NotBefore, NotAfter: r.Bundle.Leaf.NotAfter.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			issuance := func(template, parent *x509.Certificate, public, private any) *x509.Certificate {
				t.Helper()
				der, err := x509.CreateCertificate(rand.Reader, template, parent, public, private)
				if err != nil {
					t.Fatal(err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				return cert
			}
			issuer = issuance(issuer, issuer, issuerKey.Public(), issuerKey)
			r.Bundle.Leaf = issuance(r.Bundle.Leaf, issuer, leafKey.Public(), issuerKey)
			r.Bundle.Chain = []*x509.Certificate{issuer}
			r.Fingerprint = pki.Fingerprint(r.Bundle.Leaf)
			d.SetFaults(panosdouble.Faults{SeparateChain: separate})
			name, err := a.Stage(ctx, target, r)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Import(ctx, target, r, name); err != nil {
				t.Fatal(err)
			}
			if found, err := a.ChainPresent(ctx, target, r); err != nil || found == separate {
				t.Fatalf("initial chain evidence = %v, %v", found, err)
			}
			for range 2 {
				if err := a.ImportChain(ctx, target, r); err != nil {
					t.Fatal(err)
				}
			}
			b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
			c := adapters.Change{From: panosdouble.Factory, To: name}
			if err := a.Bind(ctx, target, b, c); err != nil {
				t.Fatal(err)
			}
			if _, err := a.CaptureApply(ctx, target, b, c); err != nil {
				t.Fatal(err)
			}
			if found, err := a.ChainPresent(ctx, target, r); err != nil || !found || (d.Count("issuer") == 1) != separate {
				t.Fatalf("final chain evidence = %v, %v, issuer imports = %d", found, err, d.Count("issuer"))
			}
		})
	}
}

func TestPANOSDetectsTLSProfileOnHTTPSManagementInterface(t *testing.T) {
	d, target, r := testFirewall(t)
	d.SetFaults(panosdouble.Faults{SelfInterface: true})
	a, ctx := New(), t.Context()
	service := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
	management := binding(KindManagementProfile, service.Params)
	if _, err := a.Plan(ctx, target, r, []adapters.Binding{service}); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("service plan on the management connection: %v", err)
	}
	kind, _ := a.Manifest().BindingKind(management.Kind)
	if _, err := a.Plan(ctx, target, r, []adapters.Binding{management}); err != nil || !kind.AffectsControlChannel {
		t.Fatalf("management plan = %v, kind = %+v", err, kind)
	}
	if _, err := a.Plan(ctx, target, r, []adapters.Binding{management, service}); cause.Of(err).Code != cause.PANOSMixedPhase {
		t.Fatalf("mixed plan = %v", err)
	}
	inv, err := a.Inventory(ctx, target)
	if err != nil || !strings.Contains(strings.Join(inv.Bindings[management.Key()], ","), panosdouble.Factory) {
		t.Fatalf("management inventory = %+v, %v", inv, err)
	}
}
