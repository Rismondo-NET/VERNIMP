package opnsense

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type countingTransport int

func (t *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	*t++
	return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOPNsenseWriteWithUnconfirmedHTTPStatus(t *testing.T) {
	for _, status := range []int{202, 204, 302} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			target := adapters.Target{
				BaseURL: "https://127.0.0.1", Token: vault.SecretString("test-key:test-secret"),
				HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					calls++
					return &http.Response{StatusCode: status, Body: http.NoBody, Header: http.Header{"Location": {"/elsewhere"}}}, nil
				})},
			}
			err := write(t.Context(), target, "/api/openvpn/service/reconfigure", nil)
			if err == nil || remote.KindOf(err) != remote.Unknown || calls != 1 {
				t.Fatalf("HTTP %d produced %v after %d requests", status, err, calls)
			}
		})
	}
}

func TestOPNsenseTrustSearchRejectsAmbiguousRefid(t *testing.T) {
	const ref = "a123456789abc"
	for _, tt := range []struct{ name, response string }{
		{"more_matches_than_requested", `{"total":2,"rows":[{"uuid":"11b10dbe-4c0a-45e0-8a4c-118cf54165ab","refid":"a123456789abc"}]}`},
		{"substring_match_only", `{"total":1,"rows":[{"uuid":"11b10dbe-4c0a-45e0-8a4c-118cf54165ab","refid":"b123456789abc"}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := adapters.Target{
				BaseURL: "https://127.0.0.1", Token: vault.SecretString("test-key:test-secret"),
				HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != "/api/trust/cert/search" || r.URL.Query().Get("rowCount") != "1" || r.URL.Query().Get("searchPhrase") != ref {
						t.Fatal("trust search was not limited to one result for the specified refid")
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tt.response))}, nil
				})},
			}
			cert, err := leafStore.lookup(t.Context(), target, ref)
			if cert != nil || remote.KindOf(err) != remote.Conflict {
				t.Fatalf("ambiguous catalog result returned a certificate or no conflict: %v", err)
			}
		})
	}
}

func TestOPNsenseBindComparesLiveSelectionBeforeWriting(t *testing.T) {
	const uuid = "11b10dbe-4c0a-45e0-8a4c-118cf54165ab"
	const from = "a123456789abc"
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	to := pki.Fingerprint(leaf)[:13]
	public := base64.StdEncoding.EncodeToString(pki.EncodeCertificatesPEM(leaf))
	writes := 0
	target := adapters.Target{
		BaseURL: "https://127.0.0.1", Token: vault.SecretString("test-key:test-secret"),
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := `{"reverse":{"CustomCertificate":{"c123456789abc":{"selected":1}}}}`
			status := 200
			if r.Method == http.MethodPost {
				writes++
				body = `{"result":"saved"}`
			} else if r.URL.Path == "/api/trust/cert/search" && r.URL.Query().Get("searchPhrase") == to {
				body = fmt.Sprintf(`{"rows":[{"uuid":%q,"refid":%q,"crt":%q}],"total":1}`, uuid, to, public)
			} else if !strings.HasPrefix(r.URL.Path, "/api/caddy/reverse_proxy/get_reverse_proxy/") {
				status, body = 500, `{}`
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})},
	}
	binding := adapters.Binding{Kind: KindCaddy, Params: map[string]string{ParamUUID: uuid}}
	err = New().Bind(t.Context(), target, binding, adapters.Change{From: from, To: to})
	if remote.KindOf(err) != remote.Conflict || writes != 0 {
		t.Fatalf("stale selection = %v, %d writes", err, writes)
	}
}

func TestWriteRefusesUnrelatedPathAndFields(t *testing.T) {
	var calls countingTransport
	target := adapters.Target{
		HTTP: &http.Client{Transport: &calls}, BaseURL: "https://127.0.0.1",
		Token: vault.SecretString("test-key:test-secret"),
	}
	const id = "11b10dbe-4c0a-45e0-8a4c-118cf54165ab"
	for _, tt := range []struct {
		path string
		body any
	}{
		{"/api/core/system/reboot", nil},
		{"/api/trust/cert/del/" + id, nil},
		{"/api/caddy/reverse_proxy/set_reverse_proxy/" + id, selectionBody{"reverse", "FromDomain", "abcdef0123456"}},
		{"/api/captiveportal/settings/set_zone/" + id + "%2f..", selectionBody{"zone", "certificate", "abcdef0123456"}},
	} {
		if err := write(t.Context(), target, tt.path, tt.body); remote.KindOf(err) != remote.Terminal {
			t.Errorf("%s: refusal = %v", tt.path, err)
		}
	}
	if calls != 0 {
		t.Fatalf("write allowlist let %d requests reach the transport", calls)
	}
}

func TestOPNsenseSaysThatAPlaceIsMissing(t *testing.T) {
	target := adapters.Target{
		BaseURL: "https://127.0.0.1", Token: vault.SecretString("test-key:test-secret"),
		HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("[]\n"))}, nil
		})},
	}
	kind, uuid, err := resolve(adapters.Binding{Kind: KindCaddy, Params: map[string]string{ParamUUID: "11b10dbe-4c0a-45e0-8a4c-118cf54165ab"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = kind.selection(t.Context(), target, uuid)
	if e, ok := remote.As(err); !ok || !e.Missing {
		t.Fatalf("a place the device does not have: %v", err)
	}
}
