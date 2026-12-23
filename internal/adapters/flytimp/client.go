package flytimp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	certificatePath = "/api/automation/v1/platform-certificate"
	deploymentsPath = certificatePath + "/deployments"

	actionRead  = "platform-certificate:read"
	actionWrite = "platform-certificate:write"

	replyLimit  = 1 << 20
	reasonLimit = 300
)

var (
	uuidText  = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	tokenText = regexp.MustCompile(`^pfa_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{20,256}$`)
	codeText  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

func validUUID(s string) bool {
	return uuidText.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

type client struct {
	target   adapters.Target
	http     http.Client
	endpoint adapters.Endpoint
	host     string // host:port, for causes and pauses
	// served is the leaf of the TLS connection that carried the last answer.
	served string
}

func connect(t adapters.Target) (*client, error) {
	u, err := url.Parse(t.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || t.BaseURL != "https://"+u.Host ||
		t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "FLYTIMP requires a guarded HTTPS origin")
	}
	port := 443
	if u.Port() != "" {
		if port, err = strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
			return nil, remote.Errorf(remote.Terminal, "invalid FLYTIMP HTTPS port")
		}
	}
	if !tokenText.Match(t.Token.Reveal()) {
		return nil, remote.Errorf(remote.Terminal, "the FLYTIMP connection needs an API credential that begins with pfa_")
	}
	c := &client{target: t, http: *t.HTTP, host: u.Host, endpoint: adapters.Endpoint{Host: u.Hostname(), Port: port, SNI: u.Hostname()}}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// refusal is an answer of the API other than success, before it is told apart.
type refusal struct {
	status     int
	code       string
	reason     string // device text, bounded and reduced to one printable line
	retryAfter string
}

// call sends one request to a fixed path. A refusal is returned separately
// from a failure to get an answer. body is overwritten when the call ends.
func (c *client) call(ctx context.Context, method, path string, body []byte, out any) (*refusal, error) {
	write := method != http.MethodGet
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.host+path, nil)
	if err != nil {
		return nil, remote.Errorf(remote.Terminal, "could not build the FLYTIMP request")
	}
	if write {
		// Without GetBody the transport cannot repeat the request by itself.
		req.Body = adapters.NewSensitiveRequestBody(body)
		defer req.Body.Close()
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(c.target.Token.Reveal()))
	// The certificate of a reused connection is not a fresh observation.
	req.Close = true
	kind := remote.Retryable
	if write {
		kind = remote.Unknown
	}
	c.served = ""
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrUntrusted) {
			const detail = "The certificate at this address is outside the trust approved for this connection. If it was changed outside VERNIMP, verify it on the FLYTIMP server and pin it again."
			return nil, cause.With(remote.Errorf(kind, "%s", detail), cause.DeviceUnreachable,
				map[string]any{"endpoint": c.host, "detail": detail})
		}
		// The transport error is not wrapped: it can quote the request.
		return nil, remote.Errorf(kind, "the connection to FLYTIMP did not complete")
	}
	defer res.Body.Close()
	if res.TLS != nil && len(res.TLS.PeerCertificates) != 0 {
		c.served = pki.Fingerprint(res.TLS.PeerCertificates[0])
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, replyLimit+1))
	complete := err == nil && len(raw) <= replyLimit
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		r := &refusal{status: res.StatusCode, retryAfter: res.Header.Get("Retry-After")}
		var answer struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if complete && json.Unmarshal(raw, &answer) == nil {
			if codeText.MatchString(answer.Code) {
				r.code = answer.Code
			}
			r.reason = plainLine(answer.Error)
		}
		return r, nil
	}
	if !complete || json.Unmarshal(raw, out) != nil {
		return nil, remote.Errorf(kind, "FLYTIMP returned an answer that could not be read")
	}
	return nil, nil
}

// plainLine reduces device text to one bounded printable line.
func plainLine(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
	if r := []rune(s); len(r) > reasonLimit {
		s = string(r[:reasonLimit])
	}
	return s
}

// failure classifies the refusals every route can return. action is what the
// credential needs for the call.
func (c *client) failure(r *refusal, action string, write bool) error {
	e := remote.FromStatus(r.status, r.retryAfter, c.target.Now(), c.host, "FLYTIMP API", write)
	switch {
	case write && r.status >= 300 && r.status < 400:
		e.Kind = remote.Unknown
	case r.status == http.StatusForbidden:
		return c.missing(e, action)
	case r.status == http.StatusNotFound && r.code == "":
		return cause.With(e, cause.FLYTIMPVersionUnsupported, map[string]any{"endpoint": c.host})
	case r.code == "HTTPS_NOT_MANAGED":
		return cause.With(e, cause.FLYTIMPHTTPSNotManaged, map[string]any{"endpoint": c.host})
	}
	return e
}

func (c *client) missing(err error, action string) error {
	return cause.With(err, cause.FLYTIMPActionMissing, map[string]any{"endpoint": c.host, "action": action})
}
