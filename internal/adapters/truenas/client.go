package truenas

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/coder/websocket"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Only adapter-owned methods and paths. No discovery, redirects or fallback
// between protocols. Both transports use the caller's guarded, pinned client.
const replyLimit = 8 << 20

type operation struct {
	rpc, verb, path string
}

var (
	hostID       = operation{"system.host_id", http.MethodGet, "/system/host_id"}
	certificates = operation{"certificate.query", http.MethodGet, "/certificate"}
	general      = operation{"system.general.config", http.MethodGet, "/system/general"}
)

type client struct {
	target   adapters.Target
	api      http.Client
	endpoint adapters.Endpoint
	ws       *websocket.Conn
	seq      int
	served   string
}

func (a *Adapter) connect(ctx context.Context, t adapters.Target) (*client, error) {
	u, err := url.Parse(t.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || t.BaseURL != "https://"+u.Host ||
		t.HTTP == nil || t.Now == nil || t.Token.IsZero() || bytes.ContainsAny(t.Token.Reveal(), "\r\n") {
		return nil, remote.Errorf(remote.Terminal, "TrueNAS requires a guarded HTTPS origin and an API key")
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, remote.Errorf(remote.Terminal, "invalid TrueNAS HTTPS port")
		}
	}
	c := &client{target: t, api: *t.HTTP, endpoint: adapters.Endpoint{Host: u.Hostname(), Port: port, SNI: u.Hostname()}}
	c.api.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if a.core {
		return c, nil
	}
	// A nonzero http.Client.Timeout wraps a 101 response body. The WebSocket
	// library transfers that timeout to its handshake context before upgrading.
	ctx, cancel := clock.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, t.BaseURL+"/api/current", &websocket.DialOptions{HTTPClient: &c.api})
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			if resp.Body != nil {
				resp.Body.Close()
			}
			return nil, remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), t.Now(), u.Host, "TrueNAS WebSocket handshake", false)
		}
		return nil, remote.Errorf(remote.Retryable, "TrueNAS WebSocket handshake failed")
	}
	c.ws = conn
	c.observe(resp.TLS)
	c.ws.SetReadLimit(replyLimit)
	var ok bool
	if err := c.rpc(ctx, "auth.login_with_api_key", []any{string(t.Token.Reveal())}, &ok, false); err != nil {
		c.close()
		return nil, err
	}
	if !ok {
		c.close()
		return nil, remote.Errorf(remote.Unauthorized, "TrueNAS did not accept the API key")
	}
	return c, nil
}

func (c *client) close() {
	if c.ws != nil {
		c.ws.CloseNow()
	}
}

func (c *client) observe(state *tls.ConnectionState) {
	c.served = ""
	if state != nil && len(state.PeerCertificates) > 0 {
		c.served = pki.Fingerprint(state.PeerCertificates[0])
	}
}

func failure(method string, write bool) error {
	if write {
		return remote.Errorf(remote.Unknown, "TrueNAS %s did not confirm the change", method)
	}
	return remote.Errorf(remote.Retryable, "TrueNAS %s did not return a usable response", method)
}

func (c *client) call(ctx context.Context, op operation, params []any, out any) error {
	write := op.verb != http.MethodGet
	ctx, cancel := clock.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if c.ws != nil {
		return c.rpc(ctx, op.rpc, params, out, write)
	}
	var body io.ReadCloser
	var size int
	if write {
		if len(params) != 1 {
			return remote.Errorf(remote.Terminal, "invalid TrueNAS request")
		}
		raw, err := json.Marshal(params[0])
		if err != nil {
			return remote.Errorf(remote.Terminal, "cannot encode TrueNAS request")
		}
		size = len(raw)
		body = adapters.NewSensitiveRequestBody(raw)
		defer body.Close()
	}
	req, err := http.NewRequestWithContext(ctx, op.verb, c.target.BaseURL+"/api/v2.0"+op.path, body)
	if err != nil {
		return remote.Errorf(remote.Terminal, "invalid TrueNAS API address")
	}
	if body != nil {
		req.ContentLength = int64(size)
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+string(c.target.Token.Reveal()))
	req.Header.Set("Accept", "application/json")
	// The certificate of a reused connection is not a fresh observation.
	req.Close = true
	resp, err := c.api.Do(req)
	if err != nil {
		return failure(op.rpc, write)
	}
	defer resp.Body.Close()
	c.observe(resp.TLS)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), c.target.Now(), req.URL.Host, "TrueNAS "+op.rpc, write)
	}
	// Legacy replies may contain private fields. Decode only the public fields
	// we need and never propagate raw error messages or device-supplied bodies.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > replyLimit || json.Unmarshal(raw, out) != nil {
		return failure(op.rpc, write)
	}
	return nil
}

func (c *client) rpc(ctx context.Context, method string, params []any, out any, write bool) error {
	c.seq++
	if params == nil {
		params = []any{}
	}
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.seq, "method": method, "params": params})
	if err != nil {
		return remote.Errorf(remote.Terminal, "cannot encode TrueNAS RPC")
	}
	err = c.ws.Write(ctx, websocket.MessageText, data)
	clear(data)
	if err != nil {
		return failure(method, write)
	}
	// This client never subscribes to event streams. An unexpected response
	// cannot acknowledge a write, even if it happens to contain a result.
	typ, raw, err := c.ws.Read(ctx)
	defer clear(raw)
	var envelope struct {
		Version string `json:"jsonrpc"`
		ID      int
		Error   *struct {
			Code int
			Data struct{ Errname string }
		}
		Result json.RawMessage
	}
	if err != nil || typ != websocket.MessageText || json.Unmarshal(raw, &envelope) != nil || envelope.Version != "2.0" || envelope.ID != c.seq {
		return failure(method, write)
	}
	defer clear(envelope.Result)
	if envelope.Error != nil {
		switch envelope.Error.Code {
		case -32601, -32602:
			return remote.Errorf(remote.Terminal, "TrueNAS does not support this %s request", method)
		case -32000:
			return remote.Errorf(remote.Retryable, "TrueNAS has too many concurrent requests")
		case -32001:
			switch envelope.Error.Data.Errname {
			case "EACCES", "EPERM", "ENOTAUTHENTICATED":
				return remote.Errorf(remote.Unauthorized, "TrueNAS refused access to %s", method)
			case "EINVAL", "EEXIST":
				return remote.Errorf(remote.Conflict, "TrueNAS refused %s. Check the certificate and Web UI settings", method)
			}
		}
		return failure(method, write)
	}
	if json.Unmarshal(envelope.Result, out) != nil {
		return failure(method, write)
	}
	return nil
}
