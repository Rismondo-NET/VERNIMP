package httpapi

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// M1: a rate limit of the CA names the CA, also now that its pause is kept per
// directory, and shows neither the path nor a token of the directory.
func TestRateLimitOfTheCANamesTheCA(t *testing.T) {
	t.Parallel()
	const dir = "https://acme.example.test/acme/a/directory?key=s3cret"
	ca := store.CAProfile{ID: "ca", Name: "Example CA", DirectoryURL: dir}
	cert := store.Certificate{CAProfileID: "ca", DNSProfileIDs: []string{"dns"}}
	c := cause.Of(&remote.Error{Kind: remote.RateLimited, Host: "acme.example.test", Pause: acme.DirectoryPauseKey(dir), Msg: "new order: rate limited by the CA"})
	view := causeView{Code: c.Code, Evidence: c.Evidence}
	dnsID, caID := orderParty(cert, ca, &view)
	if dnsID != "" || caID != "ca" {
		t.Fatalf("party: dns %q, ca %q", dnsID, caID)
	}
	nameParty(&view, "caProfile", caID, "Certificate authority ", ca.Name, false)
	if !strings.HasPrefix(view.Summary, "Certificate authority Example CA (acme.example.test)") || strings.Contains(view.Summary, "s3cret") {
		t.Fatalf("summary %q", view.Summary)
	}
}
