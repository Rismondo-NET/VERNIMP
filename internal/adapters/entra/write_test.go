package entra

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOnlyCertificatePatchCanReachGraph(t *testing.T) {
	id := "10000000-1111-4000-8000-000000000001"
	app := applications + "/" + id
	calls := 0
	target := adapters.Target{Now: func() time.Time { return time.Unix(100, 0) }, HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPatch || r.URL.Scheme != "https" || r.URL.Host != graphHost || r.URL.Path != app || r.URL.RawQuery != "" {
			t.Fatal("unexpected write route")
		}
		var out map[string]map[string]any
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal("invalid write JSON")
		}
		_ = r.Body.Close()
		publishing := out["onPremisesPublishing"]
		key, _ := publishing["verifiedCustomDomainKeyCredential"].(map[string]any)
		password, _ := publishing["verifiedCustomDomainPasswordCredential"].(map[string]any)
		if len(out) != 1 || len(publishing) != 2 || len(key) != 2 || len(password) != 1 || key["type"] != "X509CertAndPassword" || key["value"] != "AQ==" || password["value"] != "synthetic non-credential" {
			t.Fatal("adapter did not produce the documented credential objects")
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})}}
	patch := customDomainPatch([]byte{1}, "synthetic non-credential")
	wrongType := patch
	wrongType.Publishing.Key.Type = "AsymmetricX509Cert"
	for _, tc := range []struct {
		host, method, path string
		query              url.Values
		body               any
	}{
		{graphHost, http.MethodPatch, app, nil, map[string]any{"displayName": "no"}},
		{graphHost, http.MethodPatch, app, nil, wrongType},
		{graphHost, http.MethodPatch, app, nil, map[string]any{"onPremisesPublishing": map[string]string{"verifiedCustomDomainKeyCredential": "AQ==", "verifiedCustomDomainPasswordCredential": "synthetic"}}},
		{graphHost, http.MethodPatch, app, url.Values{"$select": {"id"}}, patch},
		{graphHost, http.MethodPatch, app + publishingSuffix, nil, patch},
		{graphHost, http.MethodPatch, app + "%2Fowners", nil, patch},
		{graphHost, http.MethodPatch, applications + "/../servicePrincipals/" + id, nil, patch},
		{graphHost, http.MethodDelete, app, nil, patch},
		{graphHost, http.MethodPost, app, nil, patch},
		{loginHost, http.MethodPatch, app, nil, patch},
		{"example.test", http.MethodPatch, app, nil, patch},
	} {
		if err := call(context.Background(), target, tc.host, tc.method, tc.path, tc.query, tc.body, "fixture", nil); cause.Of(err).Code != "application_request_refused" {
			t.Fatal("invalid request was not refused")
		}
	}
	if calls != 0 {
		t.Fatal("invalid calls reached transport")
	}
	if err := call(context.Background(), target, graphHost, http.MethodPatch, app, nil, patch, "fixture", nil); err != nil || calls != 1 {
		t.Fatalf("allowed write did not reach Graph: %v, calls %d", err, calls)
	}
}

func TestRetryAfterIsHonouredWithBoundedInlineRetries(t *testing.T) {
	for _, tc := range []struct {
		retry      string
		wantCalls  int
		wantSleeps []time.Duration
		wantError  time.Duration
	}{
		{"2", 3, []time.Duration{2 * time.Second, 2 * time.Second}, 0},
		{"600", 1, nil, 10 * time.Minute},
	} {
		now := time.Unix(100, 0)
		calls := 0
		var waits []time.Duration
		target := adapters.Target{Now: func() time.Time { return now }, Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); now = now.Add(d); return nil },
			HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls < 3 {
					return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {tc.retry}}, Body: http.NoBody}, nil
				}
				if !now.Equal(time.Unix(104, 0)) {
					t.Fatal("request repeated before the retry interval")
				}
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			})},
		}
		err := retryRead(context.Background(), target, func() error {
			return call(context.Background(), target, graphHost, http.MethodGet, servicePrincipals, listQuery(), nil, "fixture", nil)
		})
		if calls != tc.wantCalls || !slices.Equal(waits, tc.wantSleeps) {
			t.Fatalf("calls=%d, waits=%v", calls, waits)
		}
		if tc.wantError == 0 {
			if err != nil {
				t.Fatal(err)
			}
		} else if e, ok := remote.As(err); !ok || e.Kind != remote.RateLimited || e.RetryAfter != tc.wantError || e.Host != graphHost+":443" {
			t.Fatalf("long throttle not handed to the scheduler: %v", err)
		}
	}
}

func TestGraphRedirectAndContinuationStayOnAllowlist(t *testing.T) {
	for _, location := range []string{"https://forbidden.example.test/", "https://graph.microsoft.com/beta/applications"} {
		count := 0
		tr := transportFunc(func(r *http.Request) (*http.Response, error) {
			count++
			if r.URL.Host != graphHost || r.URL.Path != servicePrincipals {
				t.Fatal("redirect reached transport")
			}
			return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {location}}, Body: io.NopCloser(strings.NewReader("untrusted response"))}, nil
		})
		target := adapters.Target{HTTP: &http.Client{Transport: tr}, Now: func() time.Time { return time.Unix(100, 0) }}
		if err := call(context.Background(), target, graphHost, http.MethodGet, servicePrincipals, listQuery(), nil, "fixture", nil); cause.Of(err).Code != "application_redirect_refused" || count != 1 {
			t.Fatalf("redirect not refused: %v", err)
		}
		for _, link := range []string{location + "?$skiptoken=next", "https://graph.microsoft.com/beta/servicePrincipals?$select=passwordCredentials&$skiptoken=next", "https://graph.microsoft.com/beta/servicePrincipals?$skiptoken=one&$skiptoken=two"} {
			if _, err := paging(target, link); cause.Of(err).Code != "application_api_shape_changed" {
				t.Fatal("unsafe continuation accepted")
			}
		}
		if _, err := paging(target, "https://graph.microsoft.com/beta/servicePrincipals?$skiptoken=next"); err != nil {
			t.Fatal(err)
		}
	}
}
