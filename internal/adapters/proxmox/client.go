package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	apiRoot     = "/api2/json"
	maxResponse = 2 << 20
)

var (
	tokenName = regexp.MustCompile(`^[A-Za-z0-9._+@-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$`)
	tokenText = regexp.MustCompile(`^[A-Za-z0-9._-]{1,256}$`)
)

type client struct {
	target          adapters.Target
	product         product
	origin          *url.URL
	http            http.Client
	auth            string
	ticket          string
	csrf            string
	peerFingerprint string // leaf on the most recent successful TLS connection for this API session
}

func (a *Adapter) connect(ctx context.Context, t adapters.Target) (*client, error) {
	base, err := url.Parse(t.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.Path != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" ||
		t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "invalid guarded Proxmox connection")
	}
	c := &client{target: t, product: a.product, origin: base, http: *t.HTTP}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	credential := string(t.Token.Reveal())
	if c.product == mail {
		if err := c.signIn(ctx, credential); err != nil {
			return nil, err
		}
		return c, nil
	}
	prefix, separator := "PVEAPIToken=", "="
	if c.product == backup {
		prefix, separator = "PBSAPIToken=", ":"
	}
	id, secret, ok := strings.Cut(strings.TrimPrefix(credential, prefix), separator)
	if !ok || !tokenName.MatchString(id) || !tokenText.MatchString(secret) {
		return nil, remote.Errorf(remote.Terminal, "the Proxmox connection needs a token ID and its token secret")
	}
	c.auth = prefix + id + separator + secret
	return c, nil
}

func (c *client) get(ctx context.Context, path string, out any) error {
	return c.request(ctx, http.MethodGet, path, "", "", nil, false, out)
}

// request is the only transport entry point. Endpoints are constructed by
// this package and the caller's client is the netguard TLS transport.
func (c *client) request(ctx context.Context, method, path, query, contentType string, body []byte, write bool, out any) error {
	u := *c.origin
	u.Path, u.RawQuery = path, query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not build the Proxmox request")
	}
	// Do not permit a transport to replay the body of a mutation.
	if write {
		req.GetBody = nil
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	if c.auth != "" {
		req.Header.Set("Authorization", c.auth)
	}
	if c.ticket != "" {
		req.AddCookie(&http.Cookie{Name: "PMGAuthCookie", Value: c.ticket})
		if write {
			req.Header.Set("CSRFPreventionToken", c.csrf)
		}
	}
	kind := remote.Retryable
	if write {
		kind = remote.Unknown
	}
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrUntrusted) {
			const detail = "The Proxmox HTTPS certificate is outside this connection's approved trust. Verify it out of band and re-pin under approval if it changed outside VERNIMP."
			return cause.With(remote.Errorf(kind, "%s", detail), cause.DeviceUnreachable,
				map[string]any{"endpoint": c.origin.Host, "detail": detail})
		}
		// In particular, do not wrap an HTTP error that might contain a
		// response-provided URL, the submitted key, or the login material.
		return remote.Errorf(kind, "the Proxmox API connection did not complete")
	}
	defer res.Body.Close()
	c.peerFingerprint = ""
	if res.TLS != nil && len(res.TLS.PeerCertificates) != 0 {
		c.peerFingerprint = pki.Fingerprint(res.TLS.PeerCertificates[0])
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		e := remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), c.target.Now(), c.origin.Host, "Proxmox API", write)
		if write && res.StatusCode >= 300 && res.StatusCode < 400 {
			e.Kind = remote.Unknown
		}
		return e
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return remote.Errorf(kind, "the Proxmox API response could not be read")
	}
	defer clear(raw)
	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return remote.Errorf(kind, "the Proxmox API returned an invalid response")
	}
	defer clear(envelope.Data)
	defer clear(envelope.Errors)
	if len(envelope.Errors) > 0 && string(envelope.Errors) != "null" && string(envelope.Errors) != "{}" {
		return remote.Errorf(kind, "the Proxmox API returned an error envelope")
	}
	if len(envelope.Data) == 0 || (out != nil &&
		(string(envelope.Data) == "null" || json.Unmarshal(envelope.Data, out) != nil)) {
		return remote.Errorf(kind, "the Proxmox API response did not contain the requested data")
	}
	return nil
}

func (c *client) endpoint() (*adapters.Endpoint, error) {
	port := c.product.port()
	if value := c.origin.Port(); value != "" {
		var err error
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid Proxmox management port")
		}
	}
	host := c.origin.Hostname()
	return &adapters.Endpoint{Host: host, Port: port, SNI: host}, nil
}
