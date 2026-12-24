package e2e_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (w *world) spoilCredentials(object string) {
	w.t.Helper()
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE secrets SET ciphertext=zeroblob(64) WHERE object_id=?`, object); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) credentials(object, purpose string) []string {
	w.t.Helper()
	ids, err := store.SecretIDs(w.ctx, w.app.DB.SQL(), object, purpose)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids
}

// The conversion check sends an administrator here for a credential that can no
// longer be opened. Entering it again must be the end of it.
func TestReplacingACredentialRemovesTheUnreadableOne(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	for _, p := range []struct {
		path, id, purpose string
		body              map[string]any
	}{
		{"/api/v1/dns-profiles/", w.dnsID, "dns-credential", map[string]any{"credential": map[string]any{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}}},
		{"/api/v1/connection-profiles/", w.connID, "device-token", map[string]any{"token": w.dev.Token}},
	} {
		first := w.credentials(p.id, p.purpose)
		c.must(204, "PUT", p.path+p.id+"/credential", p.body)
		kept := w.credentials(p.id, p.purpose)
		if len(first) != 1 || len(kept) != 2 || kept[0] != first[0] {
			t.Fatalf("%s: a readable credential that a run may hold went: %v, then %v", p.purpose, first, kept)
		}
		w.spoilCredentials(p.id)
		c.must(204, "PUT", p.path+p.id+"/credential", p.body)
		if now := w.credentials(p.id, p.purpose); len(now) != 1 || slices.Contains(kept, now[0]) {
			t.Fatalf("%s: unreadable credentials stayed: %v of %v", p.purpose, now, kept)
		}
	}
	w.issue()
	w.drive()
	if w.versionCount() != 1 {
		t.Fatal("no certificate with the replaced credentials")
	}
}

// Some providers keep the destination inside the credential. Without the old
// one VERNIMP can't compare them, and the refusal names the way that remains.
func TestUnreadableFixedDestinationNamesTheWayOut(t *testing.T) {
	l := newRouteLab(t)
	l.spoilCredentials(l.profile)
	before := l.credentials(l.profile, "dns-credential")
	out := l.admin().must(409, "PUT", "/api/v1/dns-profiles/"+l.profile+"/credential", map[string]any{
		"credential": map[string]string{"hosted_zone_id": "Z123", "access_key_id": "SYNTHETICKEY0002", "secret_access_key": "rotated-fixture"}})
	text, _ := out["error"].(string)
	if !strings.Contains(text, "Route lab") || !strings.Contains(text, "Retire profile") || strings.Contains(text, "rotated-fixture") {
		t.Fatalf("refusal: %v", out)
	}
	if after := l.credentials(l.profile, "dns-credential"); !slices.Equal(before, after) {
		t.Fatal("a refused replacement changed the stored credential")
	}
}
