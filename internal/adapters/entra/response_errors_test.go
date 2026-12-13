package entra

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestTokenErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		errorType string
		n         int
		code      string
		kind      remote.Kind
	}{
		{"invalid_client", 700027, cause.CertificateRegistrationPending, remote.Retryable},
		{"invalid_client", 700024, "application_token_clock_skew", remote.Retryable},
		{"invalid_scope", 70011, "application_token_scope", remote.Retryable},
		{"temporarily_unavailable", 0, "application_token_unavailable", remote.Retryable},
		{"invalid_client", 700016, "application_token_client_unavailable", remote.Unauthorized},
		{"unauthorized_client", 7000112, "application_token_client_unavailable", remote.Unauthorized},
		{"invalid_request", 90002, "application_token_client_unavailable", remote.Unauthorized},
		{"invalid_client", 999999, "application_token_refused", remote.Retryable},
	} {
		body, _ := json.Marshal(map[string]any{"error": tc.errorType, "error_codes": []int{tc.n}, "error_description": "never retained"})
		res := &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(string(body)))}
		err := tokenFailure(res, time.Unix(0, 0))
		got := cause.Of(err)
		if got.Code != tc.code || remote.KindOf(err) != tc.kind || got.Evidence["httpStatus"] != 400 || !strings.Contains(err.Error(), "HTTP 400") {
			t.Errorf("%s/%d: %v %v", tc.errorType, tc.n, err, got)
		}
	}
}

func TestGraphErrorEvidenceIsBoundedAndNeverEchoesRequest(t *testing.T) {
	id := "10000000-1111-4000-8000-000000000001"
	body := func(code, message, requestID string) string {
		data, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": message, "innerError": map[string]string{"request-id": requestID}}})
		return string(data)
	}
	for _, tc := range []struct {
		json, sent string
		ok         bool
	}{
		{body("Request_BadRequest", "echo: syntheticPassword", id), "syntheticPassword", true},
		{body("syntheticPassword", "echo: syntheticPassword", id), "syntheticPassword", false},
		{body("Request_BadRequest", strings.Repeat("x", maxErrorDocument), id), "syntheticPassword", false},
	} {
		res := &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(tc.json))}
		err := graphFailure(res, time.Unix(0, 0), "/beta/applications/"+id, true, tc.sent)
		why := cause.Of(err)
		got, _ := json.Marshal(why)
		if strings.Contains(string(got), tc.sent) || strings.Contains(err.Error(), tc.sent) || (why.Evidence["graphCode"] != nil) != tc.ok || (tc.ok && why.Evidence["requestId"] != id) || why.Evidence["httpStatus"] != 400 {
			t.Fatal("Graph error leaked echoed text or lost safe diagnostics")
		}
	}
}
