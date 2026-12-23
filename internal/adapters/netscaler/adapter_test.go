package netscaler

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/netscalerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func target(t *testing.T) (*Adapter, *netscalerdouble.Double, adapters.Target, adapters.Binding) {
	t.Helper()
	clk := clock.Real()
	d := netscalerdouble.Start(t, clk)
	cert, err := netguard.DeviceTLS("127.0.0.1", []string{d.Pin}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	http := guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cert, DisableKeepAlives: true})
	b := adapters.Binding{Kind: KindCertKey, Params: map[string]string{ParamName: netscalerdouble.Site}}
	return New().(*Adapter), d, adapters.Target{BaseURL: d.URL, HTTP: http, Token: vault.SecretString(d.Credential), Now: clk.Now}, b
}

func TestNetScalerRefusedAuthAndRateLimit(t *testing.T) {
	a, d, target, _ := target(t)
	d.SetFaults(netscalerdouble.Faults{RejectAuth: true})
	if _, err := a.Identity(t.Context(), target); remote.KindOf(err) != remote.Unauthorized {
		t.Fatalf("authentication result = %v", err)
	}
	r := netscalerdouble.NewDelivery(t, clock.Real())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(netscalerdouble.Faults{Busy: true})
	err = a.Import(t.Context(), target, r, name)
	e, ok := remote.As(err)
	if !ok || e.Kind != remote.RateLimited || e.RetryAfter <= 0 || d.Count("upload") != 0 {
		t.Fatalf("rate-limited operation was not classified or reached a write: %v", err)
	}
}

func TestNetScalerBindingDisappearanceIsDrift(t *testing.T) {
	a, d, target, b := target(t)
	const name = "0000000000000000000000000000000000000000000000000000000000000000"
	d.RemoveBinding()
	state, err := a.ReadBack(t.Context(), target, name, []adapters.Binding{b})
	if err != nil || len(state.Bindings[b.Key()]) != 0 {
		t.Fatalf("missing binding was reported selected: %+v, %v", state, err)
	}
	if err := a.Bind(t.Context(), target, b, adapters.Change{To: name}); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("binding recreation was not refused: %v", err)
	}
}

func TestNetScalerMissingSerialRefusesIdentity(t *testing.T) {
	a, d, target, _ := target(t)
	d.SetFaults(netscalerdouble.Faults{NoIdentity: true})
	if id, err := a.Identity(t.Context(), target); id != "" || remote.KindOf(err) != remote.Conflict {
		t.Fatalf("identity accepted without a serial: %q, %v", id, err)
	}
}

func TestNetScalerRefusesCertkeyUsedByManagement(t *testing.T) {
	a, d, target, b := target(t)
	d.SetFaults(netscalerdouble.Faults{ManagementReference: true})
	r := netscalerdouble.NewDelivery(t, clock.Real())
	if _, err := a.Plan(t.Context(), target, r, []adapters.Binding{b}); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("plan accepted a management certkey: %v", err)
	}
}

func TestNetScalerKeepsAConflictingVersionedFile(t *testing.T) {
	a, d, target, _ := target(t)
	r := netscalerdouble.NewDelivery(t, clock.Real())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFile(fileStem(name)+".crt", pki.EncodeCertificatesPEM(netscalerdouble.NewDelivery(t, clock.Real()).Bundle.Leaf))
	if err := a.Import(t.Context(), target, r, name); remote.KindOf(err) != remote.Conflict || d.Count("upload") != 0 {
		t.Fatalf("refused an existing mismatched NetScaler file too late: %v", err)
	}
}

func TestNetScalerChecksThePreviousSelectionBeforeBind(t *testing.T) {
	a, d, target, b := target(t)
	r := netscalerdouble.NewDelivery(t, clock.Real())
	plan, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	change := adapters.Change{From: plan.Places[0].Replaces, To: plan.ObjectName}
	if err := a.Import(t.Context(), target, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	d.MoveCurrentFiles()
	if err := a.Bind(t.Context(), target, b, change); remote.KindOf(err) != remote.Conflict || d.Count("update") != 0 {
		t.Fatalf("NetScaler certkey changed since preview but reached bind: %v", err)
	}
}

func TestNetScalerRefusesCombinedLegacyFileWithoutReadingKey(t *testing.T) {
	a, d, target, b := target(t)
	d.UseCombinedFile()
	if _, err := a.ReadBack(t.Context(), target, "", []adapters.Binding{b}); remote.KindOf(err) != remote.Conflict || d.Count("read-file:old.key") != 0 {
		t.Fatalf("combined NetScaler certificate file was accepted or read: %v", err)
	}
}

func TestNetScalerRequiresHTTPS(t *testing.T) {
	_, _, target, _ := target(t)
	target.BaseURL = strings.Replace(target.BaseURL, "https://", "http://", 1)
	if _, err := connect(target); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("cleartext connection allowed: %v", err)
	}
}

func TestNetScalerUploadFilenameMustBeManaged(t *testing.T) {
	body := fileRow{Name: "vn-" + strings.Repeat("a", 32) + ".key", Location: sslDir, Encoding: "BASE64", Content: "AA=="}
	if !allowedWrite(http.MethodPost, "systemfile", "", body) {
		t.Fatal("valid upload refused")
	}
	body.Name = "operator.key"
	if allowedWrite(http.MethodPost, "systemfile", "", body) {
		t.Fatal("upload to operator path allowed")
	}
}

func TestNetScalerRefusesOtherCertkeyReferences(t *testing.T) {
	a, d, target, b := target(t)
	d.SetFaults(netscalerdouble.Faults{OtherReference: true})
	r := netscalerdouble.NewDelivery(t, clock.Real())
	if _, err := a.Plan(t.Context(), target, r, []adapters.Binding{b}); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("plan accepted a non-service reference: %v", err)
	}
}

func TestNetScalerRefusesNewReferenceAfterPlan(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	d.SetFaults(netscalerdouble.Faults{ExtraReference: true})
	err := a.Bind(t.Context(), target, b, change)
	if remote.KindOf(err) != remote.Conflict || !strings.Contains(err.Error(), "new approval") || d.Count("update") != 0 {
		t.Fatalf("certkey with an expanded reference set reached update: %v", err)
	}
}

func TestNetScalerPreservesForeignIssuerAfterUpdate(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	d.SetFaults(netscalerdouble.Faults{IssuerChangesAfterUpdate: true})
	err := a.Bind(t.Context(), target, b, change)
	if remote.KindOf(err) != remote.Conflict || d.Count("update") != 1 || d.Count("unlink") != 0 {
		t.Fatalf("bind altered an issuer assigned during update: %v", err)
	}
}

func TestNetScalerRollbackValidatesDestination(t *testing.T) {
	for _, name := range []string{"changed", "expired"} {
		t.Run(name, func(t *testing.T) {
			a, d, target, b, change := stagedDelivery(t)
			if err := a.Bind(t.Context(), target, b, change); err != nil {
				t.Fatal(err)
			}
			old, err := priorSelection(change.From)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "changed":
				r := netscalerdouble.NewDelivery(t, clock.Real())
				d.SetFile(old.Cert, pki.EncodeCertificatesPEM(r.Bundle.Leaf))
				d.SetFile(old.Key, r.Key.Reveal())
			case "expired":
				c, err := connect(target)
				if err != nil {
					t.Fatal(err)
				}
				leaf, found, err := c.leaf(t.Context(), old.Cert)
				if err != nil || !found {
					t.Fatalf("cannot read expiry: %v", err)
				}
				target.Now = func() time.Time { return leaf.NotAfter }
			}
			if err := a.Rollback(t.Context(), target, []adapters.Binding{b}, map[string]adapters.Change{b.Key(): {From: change.To, To: change.From}}); remote.KindOf(err) != remote.Conflict || d.Count("update") != 1 {
				t.Fatalf("rollback allowed a %s destination: %v", name, err)
			}
		})
	}
}

func TestNetScalerInventoryKeepsSupportedCertkeys(t *testing.T) {
	a, d, target, b := target(t)
	r := netscalerdouble.NewDelivery(t, clock.Real())
	d.SetFile("bundle.crt", pki.EncodeCertificatesPEM(r.Bundle.Leaf, r.Bundle.Leaf))
	d.SetCertkey("combined", "old.key", "old.key")
	d.SetCertkey("bundle", "bundle.crt", "old.key")
	d.SetCertkey("outside", "/tmp/leaf.crt", "old.key")
	inv, err := a.Inventory(t.Context(), target)
	if err != nil || len(inv.Objects) != 1 || inv.Objects[0].Name != netscalerdouble.Site || len(inv.Bindings[b.Key()]) != 1 {
		t.Fatalf("unsupported rows prevented usable inventory: %+v, %v", inv, err)
	}
	want := map[string]string{"combined": "separate files", "bundle": "exactly one PEM certificate", "outside": "within /nsconfig/ssl"}
	for _, place := range inv.Places {
		if reason, ok := want[place.Name]; ok {
			if place.Managed || place.Cause == nil || !strings.Contains(place.Cause.Summary, "Not manageable by VERNIMP") || !strings.Contains(place.Cause.Summary, reason) {
				t.Fatalf("unsupported certkey was not explained: %+v", place)
			}
			delete(want, place.Name)
		}
	}
	if len(want) != 0 || d.Count("read-file:old.key") != 0 {
		t.Fatalf("missing inventory rows %v or unexpected key read", want)
	}
}

func TestNetScalerReadBackUsesKeyMetadata(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	name := fileStem(change.To) + ".key"
	before := d.Count("read-file:" + name)
	if before != 2 {
		t.Fatalf("import should check for an existing key and compare one upload: %d reads", before)
	}
	for range 2 {
		state, err := a.ReadBack(t.Context(), target, change.To, []adapters.Binding{b})
		if err != nil || !state.ObjectExists {
			t.Fatalf("staged files not found: %+v, %v", state, err)
		}
	}
	if d.Count("read-file:"+name) != before {
		t.Fatal("read-back downloaded private key content")
	}
}

func TestNetScalerCAContentCollision(t *testing.T) {
	a, d, target, _ := target(t)
	r := chainedDelivery(t, target.Now())
	ca := r.Bundle.Chain[1]
	file := fileStem(caName(ca)) + ".crt"
	d.SetCertkey(caName(ca), file, "")
	d.SetFile(file, pki.EncodeCertificatesPEM(r.Bundle.Leaf))
	if err := a.ImportChain(t.Context(), target, r); remote.KindOf(err) != remote.Conflict || d.Count("upload") != 0 {
		t.Fatalf("conflicting CA content accepted: %v", err)
	}
}

func TestNetScalerReadBackAllowsIncompleteIssuerLinks(t *testing.T) {
	a, d, target, b := target(t)
	r := chainedDelivery(t, target.Now())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(t.Context(), target, r, name); err != nil {
		t.Fatal(err)
	}
	if err := a.ImportChain(t.Context(), target, r); err != nil {
		t.Fatal(err)
	}
	ca := r.Bundle.Chain[0]
	d.SetCertkey(caName(ca), fileStem(caName(ca))+".crt", "")
	state, err := a.ReadBack(t.Context(), target, name, []adapters.Binding{b})
	if err != nil || !state.ObjectExists || state.Selects(b.Key(), name) {
		t.Fatalf("incomplete chain cannot be used but should allow replanning: %+v, %v", state, err)
	}
}

func stagedDelivery(t *testing.T) (*Adapter, *netscalerdouble.Double, adapters.Target, adapters.Binding, adapters.Change) {
	t.Helper()
	a, d, target, b := target(t)
	r := netscalerdouble.NewDelivery(t, clock.Real())
	plan, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(t.Context(), target, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	return a, d, target, b, adapters.Change{From: plan.Places[0].Replaces, To: plan.ObjectName}
}

func chainedDelivery(t *testing.T, now time.Time) adapters.Request {
	t.Helper()
	makeCert := func(serial int64, name string, ca bool, parent *x509.Certificate, signer crypto.Signer) (*x509.Certificate, crypto.Signer) {
		t.Helper()
		key, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
		if ca {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, signer = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	root, signer := makeCert(1, "root", true, nil, nil)
	upper, signer := makeCert(2, "upper", true, root, signer)
	ca, signer := makeCert(3, "intermediate", true, upper, signer)
	leaf, key := makeCert(4, "leaf", false, ca, signer)
	pem, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	return adapters.Request{Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{ca, upper, root}}, Key: pem}
}

func TestNetScalerBindRequiresPlanDigest(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	old, err := priorSelection(change.From)
	if err != nil {
		t.Fatal(err)
	}
	old.ReferenceDigest = ""
	change.From = old.token()
	if err := a.Bind(t.Context(), target, b, change); remote.KindOf(err) != remote.Conflict || d.Count("update") != 0 {
		t.Fatalf("bind accepted a selection without its plan digest: %v", err)
	}
}

func TestNetScalerDroppedUploadHasUnknownOutcome(t *testing.T) {
	a, d, target, _ := target(t)
	r := netscalerdouble.NewDelivery(t, clock.Real())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(netscalerdouble.Faults{DropUpload: true})
	err = a.Import(t.Context(), target, r, name)
	if err == nil || remote.KindOf(err) != remote.Unknown || d.Count("drop-upload") != 1 || d.Count("upload") != 0 {
		t.Fatalf("unobserved upload should be unknown: %v", err)
	}
	if err := a.Import(t.Context(), target, r, name); err != nil || d.Count("upload") != 2 {
		t.Fatalf("dropped upload did not recover: %v", err)
	}
}

func TestNetScalerRejectsPrivateContentInDirectoryListing(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	d.SetFaults(netscalerdouble.Faults{DirectoryContents: true})
	_, err := a.ReadBack(t.Context(), target, change.To, []adapters.Binding{b})
	if remote.KindOf(err) != remote.Conflict || !strings.Contains(err.Error(), "returned file contents despite") ||
		strings.Contains(err.Error(), "PRIVATE KEY") || d.Count("read-file:old.key") != 0 {
		t.Fatalf("directory response with file content was not safely refused: %v", err)
	}
}

func TestNetScalerObservesAnUnreferencedCertkey(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	d.SetFaults(netscalerdouble.Faults{NoReferences: true})
	st, err := a.ReadBack(t.Context(), target, change.To, []adapters.Binding{b})
	if err != nil || st.Fingerprints[b.Key()] == "" {
		t.Fatalf("unreferenced certkey was not observed: %v", err)
	}
	if err := a.Bind(t.Context(), target, b, change); remote.KindOf(err) != remote.Conflict || d.Count("update") != 0 {
		t.Fatalf("unreferenced delivery reached bind: %v", err)
	}
}

func TestNetScalerInventoryClassifiesIssuerCertkeys(t *testing.T) {
	a, d, target, _ := target(t)
	r := chainedDelivery(t, target.Now())
	ca := r.Bundle.Chain[0]
	d.SetCertkey("operator-ca", "operator-ca.crt", "")
	d.SetFile("operator-ca.crt", pki.EncodeCertificatesPEM(ca))
	if err := a.ImportChain(t.Context(), target, r); err != nil {
		t.Fatal(err)
	}
	inv, err := a.Inventory(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	issuers := 0
	for _, p := range inv.Places {
		if p.Name == "operator-ca" || managedCA.MatchString(p.Name) {
			if p.Managed || p.Cause == nil || p.Cause.Severity != "info" || !strings.Contains(p.Cause.Summary, "used as an issuer") {
				t.Fatalf("issuer was not reported informationally: %+v", p)
			}
			issuers++
		}
	}
	if issuers != 3 {
		t.Fatalf("reported %d issuer rows, want 3", issuers)
	}
}

func TestNetScalerSaysThatACertkeyIsMissing(t *testing.T) {
	a, d, target, b := target(t)
	r := netscalerdouble.NewDelivery(t, clock.Real())
	d.SetFaults(netscalerdouble.Faults{ManagementReference: true})
	_, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if e, ok := remote.As(err); !ok || e.Missing {
		t.Fatalf("a place that is refused for another reason: %v", err)
	}
	d.SetFaults(netscalerdouble.Faults{})
	b.Params = map[string]string{ParamName: "gone"}
	_, err = a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if e, ok := remote.As(err); !ok || !e.Missing {
		t.Fatalf("a place the device does not have: %v", err)
	}
}
