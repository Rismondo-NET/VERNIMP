package recordapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// conn is the only way a zoneAPI reaches its service: one HTTPS origin, through
// the network guard, without following redirects. Its errors name the service
// and what went wrong, never a credential, a record value, a response body or
// the text of a transport error.
type conn struct {
	name    string
	base    url.URL
	client  *http.Client
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	headers http.Header
	// authorize signs or authenticates a finished request. It may call the
	// service itself to obtain a session.
	authorize func(ctx context.Context, req *http.Request, body []byte) error
	reset     quotaReset
	// codes returns the HTTP status that the error code of a 400 stands for, or
	// 0, for services that report a quota or a wrong credential that way.
	codes func(code string) int
}

// quotaReset names the header in which a service says when its quota renews,
// for services that omit Retry-After.
type quotaReset struct {
	header string
	delta  bool // seconds from now instead of a Unix time
}

func (q quotaReset) wait(h http.Header, now time.Time) time.Duration {
	if q.header == "" {
		return 0
	}
	seconds, err := strconv.ParseInt(h.Get(q.header), 10, 64)
	if err != nil {
		return 0
	}
	if !q.delta {
		seconds -= now.Unix()
	}
	return time.Duration(min(max(seconds, 0), int64(24*time.Hour/time.Second))) * time.Second
}

func dial(name string, base url.URL, roots *x509.CertPool, env dnsprovider.Env) *conn {
	policy := env.Policy
	policy.Hosts = []string{base.Hostname()}
	client := env.Guard.Client(policy, netguard.Options{
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, Time: env.Now, RootCAs: roots}, DisableKeepAlives: true,
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &conn{name: name, base: base, client: client, now: env.Now, sleep: env.Sleep, headers: http.Header{}}
}

func fail(name, host string, kind remote.Kind, code, message string) error {
	return cause.With(&remote.Error{Kind: kind, Host: host, Msg: name + ": " + message}, code, nil)
}

func (c *conn) fail(kind remote.Kind, code, message string) error {
	return fail(c.name, c.base.Host, kind, code, message)
}

// invalid reports a 2xx answer that does not have the documented form.
func (c *conn) invalid() error {
	return c.fail(remote.Retryable, cause.DNSResponseInvalid, "the API returned an unusable response")
}

// refused reports a setting at the service that the operator has to change.
func (c *conn) refused(message string) error {
	return c.fail(remote.Terminal, cause.DNSUpdateRefused, message)
}

// rejected reports a credential that the service refuses inside a 2xx answer.
func (c *conn) rejected() error {
	return c.fail(remote.Unauthorized, cause.DNSProviderAuth, "the API rejected the credential")
}

type call struct {
	method  string // GET when empty
	path    []string
	slash   bool // the documented path ends with a slash
	query   url.Values
	body    any        // sent as JSON
	form    url.Values // sent as a form; used instead of body
	header  http.Header
	out     any          // decoded from JSON when set
	reads   bool         // a POST that changes nothing, such as a query or a sign-in
	headers *http.Header // receives the header of a 2xx answer
}

// do sends one request. The status is returned with every error that has one,
// so that a caller can tell "not found" from a failure.
func (c *conn) do(ctx context.Context, r call) (int, error) {
	if r.method == "" {
		r.method = http.MethodGet
	}
	write := r.method != http.MethodGet && !r.reads
	u := c.base
	for _, segment := range r.path {
		// Every segment is a validated name or ID. Dot segments would still
		// change the path, so they never reach JoinPath.
		if segment == "" || segment == "." || segment == ".." {
			return 0, c.refused("invalid API request")
		}
		u = *u.JoinPath(url.PathEscape(segment))
	}
	if r.slash {
		u = *u.JoinPath("/")
	}
	if r.query != nil {
		u.RawQuery = r.query.Encode()
	}
	var body []byte
	contentType := ""
	switch {
	case r.form != nil:
		body, contentType = []byte(r.form.Encode()), "application/x-www-form-urlencoded"
	case r.body != nil:
		var err error
		if body, err = json.Marshal(r.body); err != nil {
			return 0, c.refused("cannot encode the API request")
		}
		contentType = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, c.refused("invalid API request")
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, from := range []http.Header{c.headers, r.header} {
		for name, values := range from {
			req.Header[name] = values
		}
	}
	if c.authorize != nil {
		if err := c.authorize(ctx, req, body); err != nil {
			return 0, err
		}
	}
	res, err := c.client.Do(req)
	if err != nil {
		return 0, transportError(c.name, c.base.Host, err, write)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if res.StatusCode == http.StatusBadRequest && c.codes != nil {
			var refusal struct{ Code string }
			data, _ := io.ReadAll(io.LimitReader(res.Body, maxBody))
			if json.Unmarshal(data, &refusal) == nil {
				if status := c.codes(refusal.Code); status != 0 {
					res.StatusCode = status
				}
			}
			clear(data)
		}
		return res.StatusCode, statusError(c.name, c.base.Host, res, c.reset, write, c.now())
	}
	if r.headers != nil {
		*r.headers = res.Header
	}
	if r.out == nil {
		return res.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	defer clear(data)
	if err != nil || len(data) > maxBody || json.Unmarshal(data, r.out) != nil {
		return res.StatusCode, unusable(c.name, c.base.Host, res, write, c.now())
	}
	return res.StatusCode, nil
}

// unusable covers a 2xx answer that cannot be read. A write may have happened.
func unusable(name, host string, res *http.Response, write bool, now time.Time) error {
	e := &remote.Error{Kind: remote.Retryable, Host: host, Msg: name + ": the API returned an unusable response",
		RetryAfter: remote.ParseRetryAfter(res.Header.Get("Retry-After"), now)}
	code := cause.DNSResponseInvalid
	if write {
		e.Kind, e.Msg, code = remote.Unknown, name+": the API did not confirm the change", cause.DNSWriteUnknown
	}
	return cause.With(e, code, nil)
}

// transportError covers a request without an answer. A write may have arrived.
func transportError(name, host string, err error, write bool) error {
	if marker := netguard.Refusal(err); marker != nil {
		return cause.With(&remote.Error{Kind: remote.Terminal, Host: host, Msg: name + ": the network policy refused the endpoint", Err: marker}, cause.DNSUpdateRefused, nil)
	}
	if write {
		return fail(name, host, remote.Unknown, cause.DNSWriteUnknown, "the API did not confirm the change")
	}
	return fail(name, host, remote.Retryable, cause.DNSProviderUnavailable, "could not reach the API")
}

// statusError classifies an answer outside 2xx.
func statusError(name, host string, res *http.Response, reset quotaReset, write bool, now time.Time) error {
	retryAfter := res.Header.Get("Retry-After")
	if res.StatusCode == http.StatusRequestTimeout {
		e := &remote.Error{Kind: remote.Retryable, Host: host, Msg: name + ": the API request timed out", RetryAfter: remote.ParseRetryAfter(retryAfter, now)}
		if write {
			e.Kind, e.Msg = remote.Unknown, name+": the API did not confirm the change"
			return cause.With(e, cause.DNSWriteUnknown, nil)
		}
		return cause.With(e, cause.DNSProviderUnavailable, nil)
	}
	e := remote.FromStatus(res.StatusCode, retryAfter, now, host, name+" record request", write)
	code := cause.DNSUpdateRefused
	switch e.Kind {
	case remote.Unauthorized:
		code = cause.DNSProviderAuth
	case remote.RateLimited:
		code = cause.DNSProviderThrottled
		// Honour the later deadline when the service states both.
		e.RetryAfter = max(e.RetryAfter, reset.wait(res.Header, now))
	case remote.Retryable:
		code = cause.DNSProviderUnavailable
	case remote.Unknown:
		code = cause.DNSWriteUnknown
	}
	return cause.With(e, code, nil)
}

func isKind(err error, kinds ...remote.Kind) bool {
	e, ok := remote.As(err)
	return ok && slices.Contains(kinds, e.Kind)
}

// unquote returns the text of a TXT value in presentation format. It removes
// one pair of quotes around a single plain string. Several strings, escapes and
// stray quotes are left as they are, so that such a value never equals a
// challenge.
func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && !strings.ContainsAny(s[1:len(s)-1], `"\`) {
		return s[1 : len(s)-1]
	}
	return s
}

func quote(s string) string { return `"` + s + `"` }

// changed reports that a write lost against another writer. The next attempt
// starts from the new state.
func (c *conn) changed() error {
	return c.fail(remote.Retryable, cause.DNSResponseInvalid, "the TXT records changed at the same time")
}

// conflict turns the statuses with which a service reports a concurrent change
// into changed.
func (c *conn) conflict(status int, err error, statuses ...int) error {
	if err != nil && slices.Contains(statuses, status) {
		return c.changed()
	}
	return err
}

// unconfirmed reports a write whose answer does not say that it happened.
func (c *conn) unconfirmed() error {
	return c.fail(remote.Unknown, cause.DNSWriteUnknown, "the API did not confirm the change")
}
