package packetfence

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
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

func TestPacketFenceWriteHTTPStatus(t *testing.T) {
	for _, tt := range []struct {
		status   int
		accepted bool
	}{{202, true}, {204, false}, {302, false}} {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			calls := 0
			s := session{target: adapters.Target{BaseURL: "https://127.0.0.1", HTTP: &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					calls++
					return &http.Response{StatusCode: tt.status, Body: http.NoBody, Header: http.Header{"Location": {"/elsewhere"}}}, nil
				}),
			}}}
			err := s.write(t.Context(), http.MethodPost, restartPath(radiusService), nil, nil)
			if (err == nil) != tt.accepted || err != nil && remote.KindOf(err) != remote.Unknown || calls != 1 {
				t.Fatalf("HTTP %d on restart produced %v after %d requests", tt.status, err, calls)
			}
			if err := s.write(t.Context(), http.MethodPut, certificatePath+KindHTTP+checkChain,
				uploadBody{Certificate: "test certificate", PrivateKey: "test key"}, nil); err == nil || remote.KindOf(err) != remote.Unknown {
				t.Fatalf("HTTP %d on upload produced %v", tt.status, err)
			}
		})
	}
}

func TestPacketFenceFrontendReadinessNeedsServedLeaf(t *testing.T) {
	s := session{target: adapters.Target{BaseURL: "https://127.0.0.1", HTTP: &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"alive":1,"pid":5,"id":"api-frontend"}`)),
				TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("old leaf")}}},
			}, nil
		}),
	}}}
	if err := s.ready(t.Context(), "api-frontend", 4, strings.Repeat("a", 64)); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("new PID with stale management TLS certificate was accepted: %v", err)
	}
}

func TestPacketFenceReadsEarlierRestartEvidence(t *testing.T) {
	evidence := readRestartEvidence(KindRADIUS, []byte(`{"radiusd-auth":4}`))
	if evidence.PIDs[radiusService] != 4 || evidence.DeadlineMS != 0 {
		t.Fatal("PID-only journal entry did not preserve the previous observation")
	}
}

func TestWriteRefusesUnrelatedPathAndPayload(t *testing.T) {
	var calls countingTransport
	target := adapters.Target{HTTP: &http.Client{Transport: &calls}, BaseURL: "https://127.0.0.1"}
	for _, tt := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/service/radiusd-auth/stop", nil},
		{http.MethodPost, "/api/v1/service/mariadb/restart", nil},
		{http.MethodPut, "/api/v1/config/certificate/radius?check_chain=disabled", uploadBody{}},
		{http.MethodPut, "/api/v1/config/certificate/http/../radius?check_chain=enabled", uploadBody{}},
	} {
		s := session{target: target, token: vault.SecretString("test-token")}
		if err := s.write(t.Context(), tt.method, tt.path, tt.body, nil); remote.KindOf(err) != remote.Terminal {
			t.Errorf("%s: refusal = %v", tt.path, err)
		}
	}
	if calls != 0 {
		t.Fatalf("write allowlist let %d requests reach the transport", calls)
	}
}
