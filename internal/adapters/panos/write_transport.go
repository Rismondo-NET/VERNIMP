package panos

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const apiPath = "/api/"

type credentials struct {
	admin           string
	key, passphrase []byte
}

func credential(target adapters.Target) (credentials, error) {
	admin, rest, ok := bytes.Cut(target.Token.Reveal(), []byte(":"))
	key, passphrase, split := bytes.Cut(rest, []byte(":"))
	if !ok || !split || !adminPattern.Match(admin) || len(key) == 0 || bytes.ContainsAny(key, " \t\r\n\x00") ||
		len(passphrase) == 0 || bytes.ContainsAny(passphrase, "\r\n\x00") {
		return credentials{}, remote.Errorf(remote.Terminal, "PAN-OS needs a vault credential in administrator:API-key:PFX-passphrase format")
	}
	return credentials{string(admin), key, passphrase}, nil
}

type response struct {
	Peer    netip.Addr `xml:"-"`
	Status  string     `xml:"status,attr"`
	Code    string     `xml:"code,attr"`
	Message struct {
		Text  string   `xml:",chardata"`
		Lines []string `xml:"line"`
	} `xml:"msg"`
	Result struct {
		XML   string `xml:",innerxml"`
		Count *int   `xml:"count,attr"`
	} `xml:"result"`
}

func post(ctx context.Context, target adapters.Target, contentType string, body io.Reader, write bool) (response, error) {
	creds, err := credential(target)
	if err != nil {
		return response{}, err
	}
	var peer atomic.Pointer[netip.Addr]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if address, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok {
				if ip, ok := netip.AddrFromSlice(address.IP); ok {
					peer.Store(&ip)
				}
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.BaseURL+apiPath, body)
	if err != nil {
		return response{}, remote.Errorf(remote.Terminal, "invalid PAN-OS management endpoint")
	}
	// net/http represents header values as strings. Convert only the API key
	// at the header boundary and keep the import passphrase in mutable bytes.
	req.Header.Set("X-PAN-KEY", string(creds.key))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/xml")
	client := *target.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	kind := remote.Retryable
	if write {
		kind = remote.Unknown
	}
	if err != nil {
		return response{}, remote.Errorf(kind, "PAN-OS request interrupted")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return response{}, remote.Errorf(kind, "PAN-OS redirected the API request")
	}
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusForbidden {
			return response{}, remote.Errorf(remote.Unauthorized, "PAN-OS refused API access")
		}
		return response{}, remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), target.Now(), req.URL.Host, "PAN-OS", write)
	}
	const maxResponse = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	defer clear(raw)
	var out response
	if err != nil || len(raw) > maxResponse || xml.Unmarshal(raw, &out) != nil {
		return response{}, remote.Errorf(kind, "PAN-OS response could not be read")
	}
	if ip := peer.Load(); ip != nil {
		out.Peer = *ip
	}
	switch out.Status {
	case "success":
		return out, nil
	case "error":
		message := out.Message.Text + " " + strings.Join(out.Message.Lines, " ")
		if strings.Contains(strings.ToLower(message), "commit lock") {
			return out, cause.With(remote.Errorf(remote.RateLimited, "PAN-OS commit lock is held"), cause.PANOSCommitBusy, nil)
		}
		switch out.Code {
		case "16", "403":
			return out, remote.Errorf(remote.Unauthorized, "PAN-OS refused API access")
		case "3", "7", "12", "17", "18":
			return out, remote.Errorf(remote.Terminal, "PAN-OS rejected the API operation")
		}
	}
	return out, remote.Errorf(kind, "PAN-OS did not confirm the API operation")
}

func form(ctx context.Context, target adapters.Target, fields url.Values, write bool) (response, error) {
	return post(ctx, target, "application/x-www-form-urlencoded", strings.NewReader(fields.Encode()), write)
}

func operation(ctx context.Context, target adapters.Target, cmd string) (response, error) {
	return form(ctx, target, url.Values{"type": {"op"}, "cmd": {cmd}}, false)
}

func config(ctx context.Context, target adapters.Target, path string, running bool) (response, error) {
	action := "get"
	if running {
		action = "show"
	}
	return form(ctx, target, url.Values{"type": {"config"}, "action": {action}, "xpath": {path}}, false)
}

// result decodes only the requested public fields and refuses unexpected envelopes.
func result(out response, dst any) error {
	if err := xml.Unmarshal([]byte("<result>"+out.Result.XML+"</result>"), dst); err != nil {
		return remote.Errorf(remote.Retryable, "invalid PAN-OS result")
	}
	return nil
}
