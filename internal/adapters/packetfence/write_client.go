package packetfence

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const loginPath = "/api/v1/login"

type session struct {
	target          adapters.Target
	token           vault.Secret
	peerFingerprint string
}

func login(ctx context.Context, target adapters.Target) (*session, error) {
	user, password, ok := strings.Cut(string(target.Token.Reveal()), ":")
	if !ok || user == "" || password == "" {
		return nil, remote.Errorf(remote.Terminal, "PacketFence requires a webservices username and password")
	}
	s := &session{target: target}
	var response struct {
		Token string `json:"token"`
	}
	body := struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{Username: user, Password: password}
	if err := s.call(ctx, http.MethodPost, loginPath, body, &response); err != nil {
		return nil, err
	}
	if len(response.Token) == 0 || len(response.Token) > 8192 || strings.ContainsFunc(response.Token, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return nil, remote.Errorf(remote.Terminal, "PacketFence login did not return a valid token")
	}
	s.token = vault.SecretString(response.Token)
	return s, nil
}

func (s *session) close() { s.token.Zero() }

func (s *session) call(ctx context.Context, method, path string, body, result any) error {
	if s.target.HTTP == nil || !strings.HasPrefix(s.target.BaseURL, "https://") {
		return remote.Errorf(remote.Terminal, "PacketFence requires a guarded HTTPS client")
	}
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return remote.Errorf(remote.Terminal, "PacketFence request could not be encoded")
		}
		defer clear(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.target.BaseURL+path, bytes.NewReader(data))
	if err != nil {
		return remote.Errorf(remote.Terminal, "PacketFence request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	if !s.token.IsZero() {
		req.Header.Set("Authorization", string(s.token.Reveal()))
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *s.target.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	kind := remote.Retryable
	if method != http.MethodGet && path != loginPath {
		kind = remote.Unknown
	}
	if err != nil {
		return remote.Errorf(kind, "PacketFence did not answer over HTTPS")
	}
	defer resp.Body.Close()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) != 0 {
		s.peerFingerprint = pki.Fingerprint(resp.TLS.PeerCertificates[0])
	}
	if resp.StatusCode != http.StatusOK {
		if kind == remote.Unknown && 200 <= resp.StatusCode && resp.StatusCode < 400 {
			// A documented asynchronous restart still needs a status read.
			if resp.StatusCode == http.StatusAccepted && method == http.MethodPost && result == nil && strings.HasPrefix(path, "/api/v1/service/") {
				return nil
			}
			return remote.Errorf(remote.Unknown, "PacketFence did not confirm the write: HTTP %d", resp.StatusCode)
		}
		var now time.Time
		if s.target.Now != nil {
			now = s.target.Now()
		}
		return remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), now, req.URL.Host, "PacketFence API request", kind == remote.Unknown)
	}
	if result == nil {
		return nil
	}
	const limit = 1 << 20
	reply, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(reply) > limit {
		return remote.Errorf(kind, "PacketFence API response was incomplete or too large")
	}
	defer clear(reply)
	if err := json.Unmarshal(reply, result); err != nil {
		return remote.Errorf(kind, "PacketFence API returned an invalid response")
	}
	return nil
}
