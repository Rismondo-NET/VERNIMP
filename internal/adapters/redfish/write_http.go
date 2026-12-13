package redfish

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

// Paths are assembled from adapter constants and validated resource IDs.
// Device-supplied links are evidence and are never passed to the HTTP client.
func (c *client) call(ctx context.Context, method, path string, body []byte, out any) (response, error) {
	if method != http.MethodGet && !allowedWrite(c.profile, c.managerID, method, path) {
		return response{}, remote.Errorf(remote.Terminal, "Redfish write path is outside the allowlist")
	}
	u := *c.origin
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return response{}, remote.Errorf(remote.Terminal, "could not build the Redfish request")
	}
	if len(body) != 0 {
		req.Body = adapters.NewSensitiveRequestBody(body)
		defer req.Body.Close()
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
	}
	user, password, ok := strings.Cut(string(c.target.Token.Reveal()), ":")
	if !ok || user == "" || password == "" {
		return response{}, remote.Errorf(remote.Unauthorized, "the Redfish credential needs a username and password separated by a colon")
	}
	req.SetBasicAuth(user, password)
	req.Header.Set("Accept", "application/json")
	write := method == http.MethodPost
	kind := remote.Retryable
	if write {
		kind = remote.Unknown
	}
	res, err := c.http.Do(req)
	if err != nil {
		return response{}, remote.Errorf(kind, "the Redfish connection did not complete")
	}
	defer res.Body.Close()
	result := response{status: res.StatusCode}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		e := remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), c.target.Now(), c.origin.Host, "Redfish API", write)
		if write && res.StatusCode >= 300 && res.StatusCode < 400 {
			e.Kind = remote.Unknown
		}
		return result, e
	}
	if out != nil {
		raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		defer clear(raw)
		if err != nil || len(raw) > maxResponse || json.Unmarshal(raw, out) != nil {
			return result, remote.Errorf(kind, "Redfish returned an unreadable API response")
		}
	}
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 {
		return result, remote.Errorf(kind, "Redfish returned no verified TLS peer evidence")
	}
	result.peer = pki.Fingerprint(res.TLS.PeerCertificates[0])
	return result, nil
}
