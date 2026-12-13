package vcenter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func openSession(ctx context.Context, t adapters.Target) (*client, error) {
	c, err := connect(t)
	if err != nil {
		return nil, err
	}
	var session string
	if _, err := c.call(ctx, http.MethodPost, sessionPath, nil, &session); err != nil {
		return nil, err
	}
	if !tokenID.MatchString(session) {
		return nil, remote.Errorf(remote.Terminal, "vCenter did not return a usable session")
	}
	c.session = session
	return c, nil
}

func (c *client) close(ctx context.Context) {
	// Logging out releases this operation's disposable authentication session.
	// A replacement can stop the API before logout. The session then expires.
	_, _ = c.call(ctx, http.MethodDelete, sessionPath, nil, nil)
	c.session = ""
}

func (c *client) call(ctx context.Context, method, path string, body []byte, out any) (string, error) {
	deviceWrite := method == http.MethodPut
	switch {
	case deviceWrite && allowedWrite(method, path):
	case method == httpGet && (path == identityPath || path == tlsPath || path == rootsPath ||
		strings.HasPrefix(path, rootsPath+"/") && opaqueID.MatchString(strings.TrimPrefix(path, rootsPath+"/"))):
	case path == sessionPath && (method == http.MethodPost || method == http.MethodDelete):
	default:
		return "", remote.Errorf(remote.Terminal, "vCenter API path is outside the allowlist")
	}

	u := *c.origin
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return "", remote.Errorf(remote.Terminal, "could not build the vCenter API request")
	}
	if len(body) != 0 {
		req.Body = adapters.NewSensitiveRequestBody(body)
		defer req.Body.Close()
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost && path == sessionPath {
		user, password, ok := strings.Cut(string(c.target.Token.Reveal()), ":")
		if !ok || user == "" || password == "" {
			return "", remote.Errorf(remote.Unauthorized, "the vCenter credential needs a username and password separated by a colon")
		}
		req.SetBasicAuth(user, password)
	} else if c.session != "" {
		req.Header.Set("vmware-api-session-id", c.session)
	}

	kind := remote.Retryable
	if deviceWrite {
		kind = remote.Unknown
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", remote.Errorf(kind, "the vCenter API connection did not complete")
	}
	defer resp.Body.Close()
	if method == httpGet && path == tlsPath && resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		failure := remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), c.target.Now(), c.origin.Host, "vCenter API", deviceWrite)
		if deviceWrite && resp.StatusCode >= 300 && resp.StatusCode < 400 {
			failure.Kind = remote.Unknown
		}
		return "", failure
	}
	if out != nil {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		defer clear(data)
		if err != nil || len(data) > maxResponse || json.Unmarshal(data, out) != nil {
			return "", remote.Errorf(kind, "vCenter returned an unreadable API response")
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) != 0 {
		c.peer = resp.TLS.PeerCertificates[0]
		return pki.Fingerprint(c.peer), nil
	}
	return "", remote.Errorf(kind, "vCenter returned no verified TLS peer evidence")
}
