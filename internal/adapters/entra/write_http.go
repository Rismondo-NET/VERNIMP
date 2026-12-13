package entra

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	servicePrincipals = "/beta/servicePrincipals"
	applications      = "/beta/applications"
	publishingSuffix  = "/onPremisesPublishing"
	tokenSuffix       = "/oauth2/v2.0/token"
	maxDocument       = 2 << 20
)

func graphReadAllowed(path string, query url.Values) bool {
	if path == applications || path == servicePrincipals {
		s, ok := strings.CutPrefix(query.Get("$filter"), "appId eq '")
		id, end := strings.CutSuffix(s, "'")
		if len(query) == 2 && len(query["$filter"]) == 1 && len(query["$select"]) == 1 && query.Get("$select") == "id,appId" && ok && end && isID(id) {
			return true
		}
	}
	if path == servicePrincipals {
		want := listQuery()
		for key, v := range query {
			if len(v) != 1 || v[0] == "" || (key != "$skip" && key != "$skiptoken" && want.Get(key) != v[0]) {
				return false
			}
		}
		return (len(query) == len(want) || len(query) == len(want)+1) && query.Get("$select") == want.Get("$select") && query.Get("$count") == want.Get("$count") && query.Get("$filter") == want.Get("$filter")
	}
	s, ok := strings.CutPrefix(path, applications+"/")
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(s, publishingSuffix)
	return ok && isID(id) && len(query) == 0
}

func allowedRequest(t adapters.Target, host, method, path string, query url.Values) bool {
	switch {
	case host == loginHost && method == http.MethodPost:
		return isID(t.Config[tenantField]) && path == "/"+t.Config[tenantField]+tokenSuffix && len(query) == 0
	case host == graphHost && method == http.MethodGet:
		return graphReadAllowed(path, query)
	case host == graphHost && method == http.MethodPatch:
		return allowedWrite(method, path) && len(query) == 0
	}
	return false
}

func endpoint(t adapters.Target, host, path string, query url.Values) (*url.URL, error) {
	base := &url.URL{Scheme: "https", Host: host}
	if t.FixedBaseURLs != nil {
		raw, ok := t.FixedBaseURLs[host]
		if !ok {
			return nil, problem(remote.Terminal, "application_endpoint_refused", "The test transport has no loopback origin for the fixed host.", nil)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return nil, problem(remote.Terminal, "application_endpoint_refused", "The fixed management origin is invalid.", nil)
		}
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, problem(remote.Terminal, "application_endpoint_refused", "A test management origin must be a loopback address.", nil)
		}
		base = u
	}
	base.Path = path
	base.RawQuery = query.Encode()
	return base, nil
}

type transientBody struct {
	mu     sync.Mutex
	reader *bytes.Reader
	data   []byte
}

func (b *transientBody) Read(dst []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reader == nil {
		return 0, http.ErrBodyReadAfterClose
	}
	return b.reader.Read(dst)
}

func (b *transientBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.reader, b.data = nil, nil
	return nil
}

func exchangeAssertion(ctx context.Context, t adapters.Target, path string, data url.Values, out any) error {
	return call(ctx, t, loginHost, http.MethodPost, path, nil, data, "", out)
}

func call(ctx context.Context, t adapters.Target, host, method, path string, query url.Values, payload any, token string, out any) error {
	if !allowedRequest(t, host, method, path, query) || t.HTTP == nil || t.Now == nil {
		return problem(remote.Terminal, "application_request_refused", "The management request is outside the adapter allowlist or has no guarded transport.", nil)
	}
	var body io.Reader
	var pfxSize int64
	var contentType string
	wrongBody := func() error {
		return problem(remote.Terminal, "application_request_refused", "The management request body is outside the allowlist.", nil)
	}
	switch method {
	case http.MethodPatch:
		patch, ok := payload.(certificatePatch)
		if !ok || patch.Publishing.Key.Type != pfxCredentialType || len(patch.Publishing.Key.Value) == 0 || patch.Publishing.Password.Value == "" || token == "" {
			return wrongBody()
		}
		data, err := json.Marshal(patch)
		if err != nil {
			return wrongBody()
		}
		// The HTTP transport can finish closing a request body after Do returns.
		// Scrub only after its last read/close, not while it may still send it.
		pfxSize = int64(len(data))
		payloadBody := &transientBody{reader: bytes.NewReader(data), data: data}
		defer payloadBody.Close()
		body = payloadBody
		contentType = "application/json"
	case http.MethodPost:
		form, ok := payload.(url.Values)
		if !ok || token != "" || len(form) != 5 || form.Get("scope") != "https://"+graphHost+"/.default" || form.Get("grant_type") != "client_credentials" ||
			form.Get("client_id") != t.Config[clientField] || !isID(form.Get("client_id")) || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || form.Get("client_assertion") == "" {
			return wrongBody()
		}
		for _, values := range form {
			if len(values) != 1 {
				return wrongBody()
			}
		}
		body, contentType = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	default:
		if payload != nil || token == "" {
			return wrongBody()
		}
	}
	u, err := endpoint(t, host, path, query)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return problem(remote.Terminal, "application_request_refused", "The management request could not be constructed.", nil)
	}
	// Never let a redirect replay an assertion or PFX, even on the same origin.
	req.GetBody = nil
	if pfxSize > 0 {
		req.ContentLength = pfxSize
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if path == servicePrincipals {
		req.Header.Set("ConsistencyLevel", "eventual")
	}
	client := *t.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	write := method == http.MethodPatch
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			return problem(remote.Terminal, "application_endpoint_refused", "The outbound guard refused the management address.", nil)
		}
		if write {
			return problem(remote.Unknown, "application_upload_unknown", "The upload answer was lost; read Graph metadata before another write.", nil)
		}
		return problem(remote.Retryable, "application_read_unavailable", "The management service could not be reached.", nil)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return problem(remote.Terminal, "application_redirect_refused", "The management service returned a redirect; it was not followed.", nil)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if host == loginHost {
			return tokenFailure(res, t.Now())
		}
		if write {
			patch := payload.(certificatePatch)
			return graphFailure(res, t.Now(), path, true, token, patch.Publishing.Password.Value, base64.StdEncoding.EncodeToString(patch.Publishing.Key.Value))
		}
		return graphFailure(res, t.Now(), path, false, token)
	}
	want := http.StatusOK
	if write {
		want = http.StatusNoContent
	}
	if res.StatusCode != want {
		if write {
			return problem(remote.Unknown, "application_upload_unknown", "Graph returned an unexpected success status; read certificate metadata before another upload.", map[string]any{"httpStatus": res.StatusCode})
		}
		return shape("HTTP status " + strconv.Itoa(res.StatusCode))
	}
	if out == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
	if err != nil {
		return problem(remote.Retryable, "application_read_unavailable", "The management response was interrupted.", nil)
	}
	if len(data) > maxDocument || json.Unmarshal(data, out) != nil {
		return shape("JSON document")
	}
	return nil
}

func shape(field string) error {
	return problem(remote.Terminal, "application_api_shape_changed", "The management response is missing a required field or its shape changed; no write is attempted on this evidence.", map[string]any{"field": field})
}

// Reads may wait briefly, but a longer delay is handed to the job scheduler
// rather than holding the connection lock. PATCH is never retried here.
func retryRead(ctx context.Context, t adapters.Target, fn func() error) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		err = fn()
		e, ok := remote.As(err)
		if !ok || e.Kind != remote.RateLimited || e.RetryAfter > 5*time.Second || t.Sleep == nil || attempt == 2 {
			return err
		}
		if err = t.Sleep(ctx, e.RetryAfter); err != nil {
			return err
		}
	}
	return err
}
