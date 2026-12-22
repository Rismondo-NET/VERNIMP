package kubernetes

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	selfReviewPath   = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	accessReviewPath = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
	allSecretsPath   = "/api/v1/secrets"
	namespacesPath   = "/api/v1/namespaces/"

	metadataAs = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"

	// A secret holds up to 1 MiB, one third more in base64, plus metadata.
	replyLimit  = 4 << 20
	reasonLimit = 300
)

var (
	namespaceText = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	secretText    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)
	tokenText     = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	// deniedText is how the API server words a right that no role gives. An
	// admission plugin also answers 403, in words of its own.
	deniedText = regexp.MustCompile(` cannot ([a-z]+) resource "`)
	// encodedText is long enough to be a token or a part of a key.
	encodedText = regexp.MustCompile(`[A-Za-z0-9+/_=-]{64}`)
)

// place is one secret in the cluster.
type place struct{ namespace, name string }

func (p place) String() string { return p.namespace + "/" + p.name }
func (p place) path() string   { return namespacesPath + p.namespace + "/secrets/" + p.name }

type client struct {
	target adapters.Target
	http   http.Client
	host   string // host:port, for causes and pauses
}

func connect(t adapters.Target) (*client, error) {
	u, err := url.Parse(t.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || t.BaseURL != "https://"+u.Host || t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "Kubernetes requires a guarded HTTPS origin")
	}
	if !tokenText.Match(t.Token.Reveal()) {
		return nil, cause.With(remote.Errorf(remote.Terminal, "the credential is not a service account token"), cause.KubernetesTokenFormat, nil)
	}
	c := &client{target: t, http: *t.HTTP, host: u.Host}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// tokenExpiry reads the expiry date the token states about itself. The API
// server decides; this date only explains a refusal and warns in time.
func tokenExpiry(token vault.Secret) time.Time {
	parts := strings.Split(string(token.Reveal()), ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Expires int64 `json:"exp"`
	}
	if err != nil || json.Unmarshal(raw, &claims) != nil || claims.Expires <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Expires, 0).UTC()
}

// refusal is an answer of the API server other than success.
type refusal struct {
	status     int
	native     bool   // the answer has the form Kubernetes gives its refusals
	resource   string // what the refusal is about, for example "secrets"
	denied     string // the verb a role does not allow
	message    string // one bounded printable line
	retryAfter string
}

type request struct {
	method, path string
	query        url.Values
	accept       string
	body         []byte // overwritten when the call ends
	write        bool
}

// call sends one request. A refusal is returned separately from a failure to
// get an answer. The caller clears the returned body, which can hold keys.
func (c *client) call(ctx context.Context, r request) ([]byte, *refusal, error) {
	if !allowed(r.method, r.path) {
		return nil, nil, remote.Errorf(remote.Terminal, "the Kubernetes request is outside the allowlist")
	}
	u := url.URL{Scheme: "https", Host: c.host, Path: r.path, RawQuery: r.query.Encode()}
	req, err := http.NewRequestWithContext(ctx, r.method, u.String(), nil)
	if err != nil {
		return nil, nil, remote.Errorf(remote.Terminal, "could not build the Kubernetes request")
	}
	if len(r.body) != 0 {
		// Without GetBody the transport cannot repeat the request by itself.
		req.ContentLength = int64(len(r.body))
		req.Body = adapters.NewSensitiveRequestBody(r.body)
		defer req.Body.Close()
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if r.accept != "" {
		req.Header.Set("Accept", r.accept)
	}
	req.Header.Set("Authorization", "Bearer "+string(c.target.Token.Reveal()))
	kind := remote.Retryable
	if r.write {
		kind = remote.Unknown
	}
	res, err := c.http.Do(req)
	if errors.Is(err, netguard.ErrUntrusted) {
		return nil, nil, cause.With(remote.Errorf(kind, "the certificate of the API server is not trusted by this connection"),
			cause.KubernetesUntrusted, map[string]any{"endpoint": c.host})
	}
	if err != nil {
		// The transport error is not wrapped: it can quote the request.
		return nil, nil, &remote.Error{Kind: kind, Host: c.host, Msg: "the connection to the Kubernetes API server did not complete"}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, replyLimit+1))
	complete := err == nil && len(raw) <= replyLimit
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		if !complete && !r.write {
			clear(raw)
			return nil, nil, remote.Errorf(remote.Retryable, "the answer of the Kubernetes API server could not be read")
		}
		return raw, nil, nil
	}
	defer clear(raw)
	out := &refusal{status: res.StatusCode, retryAfter: res.Header.Get("Retry-After")}
	var answer struct {
		Kind    string `json:"kind"`
		Message string `json:"message"`
		Details struct {
			Kind string `json:"kind"`
		} `json:"details"`
	}
	if complete && json.Unmarshal(raw, &answer) == nil && answer.Kind == "Status" {
		out.native, out.resource, out.message = true, answer.Details.Kind, plainLine(answer.Message)
		if m := deniedText.FindStringSubmatch(answer.Message); m != nil && res.StatusCode == http.StatusForbidden {
			out.denied = m[1]
		}
	}
	return nil, out, nil
}

// plainLine reduces text of the API server to one bounded printable line. A
// message that could quote a token or key is dropped.
func plainLine(s string) string {
	if encodedText.MatchString(s) || strings.Contains(s, "PRIVATE KEY") {
		return ""
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
	if r := []rune(s); len(r) > reasonLimit {
		s = string(r[:reasonLimit])
	}
	return s
}

func missingRight(verb string, p place) error {
	return cause.With(remote.Errorf(remote.Terminal, "the service account may not %s this secret", verb),
		cause.KubernetesAccessMissing, map[string]any{"verb": verb, "namespace": p.namespace, "secret": p.name})
}

// failure classifies a refusal. Only 401 rejects the stored token: a missing
// right concerns one secret, and the others are still delivered.
func (c *client) failure(r *refusal, verb string, p place, write bool) error {
	e := remote.FromStatus(r.status, r.retryAfter, c.target.Now(), c.host, "Kubernetes API", write)
	at := map[string]any{"endpoint": c.host}
	switch {
	case r.status == http.StatusUnauthorized:
		if until := tokenExpiry(c.target.Token); !until.IsZero() && !c.target.Now().Before(until) {
			at["expired"] = until.Format(time.DateOnly)
			return cause.With(e, cause.KubernetesTokenExpired, at)
		}
		return e
	case r.status == http.StatusTooManyRequests || r.status >= 500:
		return e
	case r.status >= 300 && r.status < 400 && write:
		e.Kind = remote.Unknown
		return e
	}
	e.Kind = remote.Terminal
	switch {
	case !r.native:
		return cause.With(e, cause.KubernetesAPIUnexpected, at)
	case r.denied == verb:
		return missingRight(verb, p)
	case r.status == http.StatusNotFound && r.resource == "namespaces":
		return cause.With(e, cause.KubernetesNamespaceMissing, map[string]any{"namespace": p.namespace})
	case (r.status == http.StatusConflict || r.status == http.StatusNotFound && r.resource == "secrets") && write:
		// Nothing was written. The next attempt reads the secret again and
		// stops if it is not the planned one any more.
		e.Kind = remote.Retryable
		return cause.With(e, cause.KubernetesSecretChanged, p.evidence())
	}
	evidence := p.evidence()
	evidence["reason"] = r.message
	return cause.With(e, cause.KubernetesRefused, evidence)
}

func (p place) evidence() map[string]any {
	if p == (place{}) {
		return map[string]any{}
	}
	return map[string]any{"namespace": p.namespace, "secret": p.name}
}
