package opnsense

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

var errMissingEndpoint = errors.New("OPNsense API resource is unavailable")

func call(ctx context.Context, target adapters.Target, method, path string, body, result any) error {
	key, secret, ok := strings.Cut(string(target.Token.Reveal()), ":")
	if !ok || key == "" || secret == "" {
		return remote.Errorf(remote.Terminal, "OPNsense requires an API key and secret")
	}
	if target.HTTP == nil || !strings.HasPrefix(target.BaseURL, "https://") {
		return remote.Errorf(remote.Terminal, "OPNsense requires a guarded HTTPS client")
	}
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return remote.Errorf(remote.Terminal, "OPNsense request could not be encoded")
		}
		defer clear(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.BaseURL+path, bytes.NewReader(data))
	if err != nil {
		return remote.Errorf(remote.Terminal, "OPNsense request could not be built")
	}
	req.SetBasicAuth(key, secret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *target.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	kind := remote.Retryable
	if method != http.MethodGet {
		kind = remote.Unknown
	}
	if err != nil {
		return remote.Errorf(kind, "OPNsense did not answer over HTTPS")
	}
	defer resp.Body.Close()
	if method == http.MethodGet && resp.StatusCode == http.StatusNotFound {
		return &remote.Error{Kind: remote.Terminal, Msg: "OPNsense read", Err: errMissingEndpoint, Missing: true}
	}
	if resp.StatusCode != http.StatusOK {
		if kind == remote.Unknown && 200 <= resp.StatusCode && resp.StatusCode < 400 {
			return remote.Errorf(remote.Unknown, "OPNsense did not confirm the write: HTTP %d", resp.StatusCode)
		}
		var now time.Time
		if target.Now != nil {
			now = target.Now()
		}
		return remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), now, req.URL.Host, "OPNsense API request", kind == remote.Unknown)
	}
	const limit = 4 << 20
	reply, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(reply)
	if err != nil || len(reply) > limit {
		return remote.Errorf(kind, "OPNsense API response was incomplete or too large")
	}
	if err := json.Unmarshal(reply, result); err != nil {
		return remote.Errorf(kind, "OPNsense API returned an invalid response")
	}
	return nil
}
