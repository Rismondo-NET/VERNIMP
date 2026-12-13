package entra

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const maxErrorDocument = 16 << 10

var graphCode = regexp.MustCompile(`^[A-Za-z_]{1,64}$`)

func readErrorBody(res *http.Response, out any) bool {
	data, err := io.ReadAll(io.LimitReader(res.Body, maxErrorDocument+1))
	defer clear(data)
	return err == nil && len(data) <= maxErrorDocument && json.Unmarshal(data, out) == nil
}

// Do not retain Graph's raw message, which can echo the request. Record only
// its presence and strictly shaped machine-readable diagnostics. Also refuse
// diagnostics that match or are part of any credential in the failed request.
func graphFailure(res *http.Response, now time.Time, path string, write bool, sent ...string) error {
	var body struct {
		Error struct {
			Code, Message string
			Inner         struct {
				RequestID string `json:"request-id"`
			} `json:"innerError"`
		} `json:"error"`
	}
	safe := func(v string) bool {
		return !slices.ContainsFunc(sent, func(s string) bool { return s != "" && (strings.Contains(s, v) || strings.Contains(v, s)) })
	}
	status := res.StatusCode
	ev := map[string]any{"httpStatus": status}
	if readErrorBody(res, &body) {
		if v := body.Error.Code; graphCode.MatchString(v) && safe(v) {
			ev["graphCode"] = v
		}
		if body.Error.Message != "" {
			ev["graphMessageOmitted"] = true
		}
	}
	for _, v := range []string{res.Header.Get("request-id"), body.Error.Inner.RequestID} {
		if isID(strings.ToLower(v)) && safe(v) {
			ev["requestId"] = v
			break
		}
	}
	e := remote.FromStatus(status, res.Header.Get("Retry-After"), now, net.JoinHostPort(graphHost, "443"), "Graph request", write)
	code := "application_graph_refused"
	switch {
	case e.Kind == remote.Unknown:
		code = "application_upload_unknown"
	case e.Kind == remote.RateLimited:
		code = cause.DeviceRateLimited
		e.RetryAfter = max(time.Second, e.RetryAfter)
	case e.Kind == remote.Retryable || status == http.StatusUnauthorized:
		// This is a Graph bearer failure, not a rejection of the signing key.
		code, e.Kind = "application_graph_unavailable", remote.Retryable
	case status == http.StatusForbidden:
		e.Kind = remote.Terminal
		if write {
			code = "application_certificate_permission_denied"
		} else if strings.HasSuffix(path, publishingSuffix) && (ev["graphCode"] == "Authorization_RequestDenied" || ev["graphCode"] == "ErrorAccessDenied") {
			code = "application_not_managed"
		}
	}
	return cause.With(e, code, ev)
}

func tokenFailure(res *http.Response, now time.Time) error {
	var body struct {
		Error string `json:"error"`
		Codes []int  `json:"error_codes"`
		Trace string `json:"trace_id"`
	}
	status := res.StatusCode
	ev := map[string]any{"httpStatus": status}
	if !readErrorBody(res, &body) {
		body.Error, body.Codes, body.Trace = "", nil, ""
	}
	if isID(strings.ToLower(body.Trace)) {
		ev["requestId"] = body.Trace
	}
	e := remote.FromStatus(status, res.Header.Get("Retry-After"), now, net.JoinHostPort(loginHost, "443"), "token request", false)
	if e.Kind == remote.RateLimited {
		e.RetryAfter = max(time.Second, e.RetryAfter)
		return cause.With(e, cause.DeviceRateLimited, ev)
	}
	e.Kind = remote.Retryable
	code := "application_token_refused"
	if status >= 500 || body.Error == "temporarily_unavailable" || body.Error == "server_error" {
		return cause.With(e, "application_token_unavailable", ev)
	}
	if body.Error == "invalid_scope" {
		code = "application_token_scope"
	}
	for _, n := range body.Codes {
		if n >= 10000 && n <= 9999999 {
			ev["aadstsCode"] = n
		}
		switch {
		case body.Error == "invalid_scope" || n == 70011 || n == 700022 || n == 1002012:
			return cause.With(e, "application_token_scope", ev)
		case body.Error == "invalid_client" && n == 700027:
			return cause.With(e, cause.CertificateRegistrationPending, ev)
		case body.Error == "invalid_client" && n == 700024:
			return cause.With(e, "application_token_clock_skew", ev)
		case (body.Error == "invalid_client" || body.Error == "unauthorized_client" || body.Error == "invalid_request") && (n == 700016 || n == 7000112 || n == 90002):
			e.Kind = remote.Unauthorized
			return cause.With(e, "application_token_client_unavailable", ev)
		}
	}
	return cause.With(e, code, ev)
}
