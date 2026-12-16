package lifecycle

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestDeviceProposalNeedsExactInventoryEvidence(t *testing.T) {
	fp := strings.Repeat("a", 64)
	use := workerchan.CertificateUse{Provider: "ldaps", Place: "Local TLS dc.lab.test:636", Fingerprint: fp}
	inv := workerchan.InventoryResult{Certificates: []workerchan.Installed{{Fingerprint: fp}}, Discovery: &workerchan.Discovery{
		Coverage: map[string]string{"personal_store": "read", "ldaps": "partial"}, Uses: []workerchan.CertificateUse{use}}}
	match := func(place, dest string) bool {
		raw, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		p := requesttrack.Proposal{Purpose: "adoption", Selection: requesttrack.Selection(requesttrack.Scope("wh", "op"), dest, fp, place)}
		return resolveProposal(raw, "wh", "op", dest, p) != nil
	}
	if !match(use.Place, "windows_ldaps") || match(use.Place, "iis") {
		t.Fatal("wrong service")
	}
	inv.Discovery.Uses[0].Place = "NTDS candidate"
	if match("NTDS candidate", "windows_ldaps") {
		t.Fatal("store candidate accepted")
	}
	inv.Discovery.Uses[0] = use
	inv.Discovery.Uses[0].Shared = true
	if match(use.Place, "windows_ldaps") {
		t.Fatal("shared service accepted")
	}
	inv.Discovery.Uses[0] = use
	inv.Discovery.Uses = append(inv.Discovery.Uses, use)
	if match(use.Place, "windows_ldaps") {
		t.Fatal("ambiguous service accepted")
	}
	inv.Discovery.Uses = inv.Discovery.Uses[:1]
	inv.Certificates = nil
	if match(use.Place, "windows_ldaps") {
		t.Fatal("missing certificate accepted")
	}
	now := time.Unix(100000, 0)
	if recentInventory(now, store.Ms(now.Add(time.Millisecond))) || !recentInventory(now, store.Ms(now.Add(-proposalAge))) || recentInventory(now, store.Ms(now.Add(-proposalAge-time.Millisecond))) {
		t.Fatal("inspection time bounds")
	}
}
