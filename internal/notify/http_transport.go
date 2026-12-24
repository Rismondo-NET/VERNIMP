package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

var trustedRoots = Field{ID: "roots_pem", Label: "Trusted CA certificates (PEM)", Type: "pem"}

func validatePost(p profile, raw string, allowQuery bool) error {
	u, err := httpsURL(raw)
	if err != nil || (!allowQuery && (u.RawQuery != "" || u.ForceQuery)) {
		return invalid("url", "must be an HTTPS URL without userinfo or a fragment, and without a query for push servers")
	}
	if token := p.secret("token"); strings.ContainsFunc(token, func(r rune) bool { return r < '!' || r > '~' }) {
		return invalid("token", "must contain only visible ASCII without spaces")
	}
	_, err = rootPool(setting[string](p, "roots_pem"))
	return err
}

func (t transport) postJSON(ctx context.Context, p profile, m Message, raw string, payload any) Result {
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}.failed(Parked, "request", "notification_message_invalid", "The notification message could not be encoded.")
	}
	headers := http.Header{"Content-Type": {"application/json"}}
	return t.post(ctx, p, m.ID, raw, body, headers, "not_required")
}

// Only local classifications leave the transport. In particular, never
// return an HTTP error, redirect Location, or body from a push receiver.
func (t transport) post(ctx context.Context, p profile, messageID, raw string, body []byte, headers http.Header, auth string) Result {
	var r Result
	u, err := httpsURL(raw)
	if err != nil {
		return r.failed(Parked, "request", "notification_message_invalid", "The channel address is invalid.")
	}
	d, err := t.destination(ctx, u.Hostname())
	if err != nil {
		return resolutionFailure(r, err)
	}
	r.step("resolved", "ok")
	var connected, handshake, started atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				handshake.Store(true)
			}
		},
		WroteHeaders: func() { started.Store(true) },
		WroteRequest: func(httptrace.WroteRequestInfo) { started.Store(true) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return r.failed(Parked, "request", "notification_message_invalid", "The notification request could not be created.")
	}
	req.Header = headers
	req.Header.Set("X-Vernimp-Message-Id", messageID)
	c := d.Client(netguard.Options{TLS: t.tls(u.Hostname(), setting[string](p, "roots_pem")), Timeout: sendTimeout, DisableKeepAlives: true})
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if !connected.Load() && !handshake.Load() && err != nil {
		return r.failed(Retrying, "connected", "notification_connect_failed", "The HTTPS server could not be reached.")
	}
	r.step("connected", "ok")
	if !handshake.Load() && err != nil {
		return tlsFailure(r)
	}
	r.step("tls", "ok")
	r.step("authenticated", auth)
	if err != nil {
		if started.Load() {
			return r.failed(Unknown, "accepted", "notification_outcome_unknown", "The notification request was sent, but the receiver did not confirm whether it accepted it.")
		}
		return r.failed(Retrying, "accepted", "notification_webhook_failed", "The notification request could not be sent.")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return r.accepted()
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return r.failed(Parked, "accepted", "notification_redirect_refused", "The notification receiver returned a redirect; no alternate URL was contacted.")
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return r.failed(Parked, "accepted", "notification_auth_failed", "The notification receiver refused authentication or access.")
	case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		r.retryAt = retryAfter(resp.Header.Get("Retry-After"), t.clk.Now())
		return r.failed(Retrying, "accepted", "notification_webhook_failed", "The notification receiver returned a temporary failure.")
	default:
		return r.failed(Parked, "accepted", "notification_rejected", "The notification receiver rejected the request.")
	}
}

func retryAfter(raw string, now time.Time) time.Time {
	const maxWait = time.Hour
	raw = strings.TrimSpace(raw)
	if seconds, err := strconv.ParseUint(raw, 10, 64); err == nil {
		return now.Add(time.Duration(min(seconds, uint64(maxWait/time.Second))) * time.Second)
	}
	if at, err := http.ParseTime(raw); err == nil {
		return now.Add(min(at.Sub(now), maxWait))
	}
	return time.Time{}
}

func clipUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const ellipsis = "…"
	n -= len(ellipsis)
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + ellipsis
}

func clickableConsoleURL(raw string) string {
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil {
		return u.String()
	}
	return ""
}

func notificationSeverity(m Message) string {
	if m.Cause != nil {
		switch m.Cause.Severity {
		case "warning", "error", "critical":
			return m.Cause.Severity
		}
	}
	return "info"
}

func notificationPriority(m Message) int {
	switch notificationSeverity(m) {
	case "critical":
		return 5
	case "error":
		return 4
	case "warning":
		return 3
	default:
		return 3
	}
}

func notificationContext(m Message) string {
	severity := notificationSeverity(m)
	line := strings.ToUpper(severity[:1]) + severity[1:]
	if m.Object != nil {
		line += " · " + m.Object.Name
	}
	return line
}

func notificationExplanation(m Message) string {
	lines := []string{m.Title, "", m.NextAction}
	if m.Cause != nil {
		lines[1] = m.Cause.Summary
	}
	return strings.Join(slices.DeleteFunc(lines, func(line string) bool { return line == "" }), "\n")
}

func notificationDetails(m Message) string {
	if m.Overview != nil {
		return m.mail.Text
	}
	if m.ExpiryWindow != nil {
		return m.ExpiryWindow.text()
	}
	if m.Summary != nil {
		return m.summaryText()
	}
	if m.Group != nil {
		return notificationExplanation(m) + "\n" + m.Group.text(m.Cause)
	}
	return notificationExplanation(m)
}
