package proxmox

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestCertificateWriteAllowlist(t *testing.T) {
	base := "/api2/json/nodes/pve-01/certificates/"
	for _, tt := range []struct {
		p                product
		node, verb, path string
		want             bool
	}{
		{ve, "pve-01", http.MethodPost, base + "custom", true},
		{ve, "pve-01", http.MethodDelete, base + "custom", true},
		{backup, "pve-01", http.MethodPost, base + "custom", true},
		{mail, "pve-01", http.MethodPost, base + "custom/api", true},
		{ve, "pve-01", http.MethodPost, base + "acme", false},
		{ve, "pve-01", http.MethodPost, base + "custom?force=1", false},
		{ve, "pve-01", http.MethodPost, base + "custom/..", false},
		{ve, "pve-01", http.MethodPost, base + "%63ustom", false},
		{ve, "pve-02", http.MethodPost, base + "custom", false},
		{ve, "../pve-01", http.MethodPost, "/api2/json/nodes/../pve-01/certificates/custom", false},
		{ve, "pve-01", http.MethodPut, base + "custom", false},
		{backup, "pve-01", http.MethodDelete, base + "custom", false},
		{mail, "pve-01", http.MethodDelete, base + "custom/api", false},
		{mail, "pve-01", http.MethodPost, base + "custom/smtp", false},
	} {
		if got := allowedWrite(tt.p, tt.node, tt.verb, tt.path); got != tt.want {
			t.Errorf("%d %s %s (local %s): allowed=%t, want %t", tt.p, tt.verb, tt.path, tt.node, got, tt.want)
		}
	}
}

type writeTransportFunc func(*http.Request) (*http.Response, error)

func (f writeTransportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCertificateWriteChecksAllowlistBeforeTransport(t *testing.T) {
	calls := 0
	c := client{
		product: ve,
		origin:  &url.URL{Scheme: "https", Host: "node.test"},
		http: http.Client{Transport: writeTransportFunc(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("unexpected request to the transport")
		})},
	}
	err := c.write(t.Context(), "node-01", http.MethodPost, certificateRoot("node-01")+"acme", "", nil)
	if remote.KindOf(err) != remote.Terminal || calls != 0 {
		t.Fatalf("forbidden certificate mutation reached transport (%d calls): %v", calls, err)
	}
}
