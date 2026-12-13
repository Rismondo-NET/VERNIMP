package e2e_test

import (
	"crypto/x509"
	"encoding/pem"
	"regexp"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
)

const inspectCertificatePath = "/api/v1/connection-profiles/inspect-certificate"

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func init() {
	registerEndpointChecks(beforeSignOut, "device certificate", func(w *world, c *client) {
		c.must(200, "POST", inspectCertificatePath, map[string]any{
			"adapter": fortios.Type, "environment": "lab", "host": w.dev.Host, "port": w.dev.Port, "allowLoopback": true,
		})
	})
}

// Inspecting the certificate a device serves is a TLS handshake only: it reads
// the leaf and its public key pin, sends no HTTP request to the device and
// saves no connection profile.
func TestInspectCertificateReadsTheServedLeafOverTLSOnly(t *testing.T) {
	w := newWorld(t)
	c := w.admin()

	block, _ := pem.Decode([]byte(w.dev.FactoryCertPEM()))
	if block == nil {
		t.Fatal("the double's factory certificate is not PEM")
	}
	factory, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	request := func() map[string]any {
		return map[string]any{"adapter": fortios.Type, "environment": "lab", "host": w.dev.Host, "port": w.dev.Port, "allowLoopback": true}
	}
	profiles := func() int {
		return len(objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]))
	}
	beforeProfiles := profiles()
	beforeCalls := w.dev.Calls("")

	out := c.must(200, "POST", inspectCertificatePath, request())
	w.expect(out, "host", w.dev.Host)
	w.expect(out, "port", float64(w.dev.Port))
	fingerprint, _ := out["fingerprint"].(string)
	if !sha256Hex.MatchString(fingerprint) || fingerprint != w.dev.FactoryFingerprint() {
		t.Fatalf("fingerprint %q, want the served leaf's SHA-256 %q", fingerprint, w.dev.FactoryFingerprint())
	}
	spki, _ := out["spki"].(string)
	if !sha256Hex.MatchString(spki) || spki != w.dev.FactoryPin() {
		t.Fatalf("spki %q, want the served leaf's public key pin %q", spki, w.dev.FactoryPin())
	}
	notAfter, err := time.Parse(time.RFC3339, stringField(out, "notAfter"))
	if err != nil {
		t.Fatalf("notAfter %v: %v", out["notAfter"], err)
	}
	if !notAfter.Equal(factory.NotAfter.Truncate(time.Second)) {
		t.Fatalf("notAfter %s, want %s", notAfter, factory.NotAfter)
	}
	if stringField(out, "chainResult") == "" {
		t.Fatalf("no chain result in %v", out)
	}
	// The factory certificate names 127.0.0.1, the address that was inspected.
	w.expect(out, "nameMatch", true)
	for _, leaked := range []string{"token", "id", "pins"} {
		if _, ok := out[leaked]; ok {
			t.Fatalf("the inspection answer carries %q: %v", leaked, out)
		}
	}

	// Refusals: a credential, a role below administrator, an invalid port, and
	// loopback the request does not allow.
	withToken := request()
	withToken["token"] = w.dev.Token
	c.must(400, "POST", inspectCertificatePath, withToken)
	w.user("operator").must(403, "POST", inspectCertificatePath, request())
	for _, port := range []int{0, -1, 65536} {
		bad := request()
		bad["port"] = port
		c.must(400, "POST", inspectCertificatePath, bad)
	}
	noLoopback := request()
	delete(noLoopback, "allowLoopback")
	c.must(403, "POST", inspectCertificatePath, noLoopback)
	noLoopback["allowLoopback"] = false
	c.must(403, "POST", inspectCertificatePath, noLoopback)

	if got := profiles(); got != beforeProfiles {
		t.Fatalf("inspection saved a connection profile: %d before, %d after", beforeProfiles, got)
	}
	if got := w.dev.Calls(""); got != beforeCalls {
		t.Fatalf("inspection sent %d HTTP requests to the device: %v", got-beforeCalls, w.dev.CallsList()[beforeCalls:])
	}
}

func stringField(m map[string]any, field string) string {
	s, _ := m[field].(string)
	return s
}
