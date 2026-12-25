package routeros

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	replyLimit = 8 << 20
	// The router ends a command after 60 seconds, so a longer wait learns nothing.
	callTimeout = 65 * time.Second
)

// record is one entry of a menu. RouterOS sends every value as a string.
type record map[string]string

// UnmarshalJSON refuses null. It would read as an empty value, and "no
// certificate selected" is an answer that must be certain.
func (r *record) UnmarshalJSON(b []byte) error {
	var values map[string]*string
	if err := json.Unmarshal(b, &values); err != nil {
		return err
	}
	if values == nil {
		return errors.New("null is not a record")
	}
	*r = make(record, len(values))
	for name, value := range values {
		if value == nil {
			return errors.New("null is not a value")
		}
		(*r)[name] = *value
	}
	return nil
}

func (r record) yes(name string) bool { return r[name] == "true" || r[name] == "yes" }

func credential(s vault.Secret) (user, password string, err error) {
	user, password, ok := strings.Cut(string(s.Reveal()), ":")
	if !ok || user == "" || password == "" || strings.ContainsAny(user+password, "\r\n") {
		return "", "", remote.Errorf(remote.Terminal, "RouterOS requires a user name and a password in the form username:password")
	}
	return user, password, nil
}

func origin(t adapters.Target) (*url.URL, error) {
	u, err := url.Parse(t.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || t.BaseURL != "https://"+u.Host || t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "RouterOS requires a guarded HTTPS address")
	}
	return u, nil
}

// exchange sends one request and returns the fingerprint of the certificate
// the router's web server presented with the answer.
func exchange(ctx context.Context, t adapters.Target, method, path string, query url.Values, in, out any) (string, error) {
	user, password, err := credential(t.Token)
	if err != nil {
		return "", err
	}
	u, err := origin(t)
	if err != nil {
		return "", err
	}
	write := method != http.MethodGet
	var body io.ReadCloser
	var size int
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return "", remote.Errorf(remote.Terminal, "RouterOS request could not be encoded")
		}
		size = len(data)
		body = adapters.NewSensitiveRequestBody(data)
		defer body.Close()
	}
	// The asterisk of a record ID stays as it is: the router does not decode
	// %2A. Every path comes from this package.
	address := t.BaseURL + "/rest" + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	ctx, cancel := clock.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return "", remote.Errorf(remote.Terminal, "RouterOS request could not be built")
	}
	req.SetBasicAuth(user, password)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.ContentLength = int64(size)
		req.Header.Set("Content-Type", "application/json")
	}
	client := *t.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	lost := remote.Retryable
	if write {
		lost = remote.Unknown
	}
	resp, err := client.Do(req)
	if err != nil {
		kind := lost
		switch {
		case errors.Is(err, netguard.ErrRefused):
			kind = remote.Terminal
		case errors.Is(err, netguard.ErrUntrusted):
			kind = remote.Retryable // the handshake failed, so nothing was sent
		}
		return "", &remote.Error{Kind: kind, Host: u.Host, Msg: "RouterOS did not answer over HTTPS", Err: err}
	}
	defer resp.Body.Close()
	served := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		served = pki.Fingerprint(resp.TLS.PeerCertificates[0])
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	defer clear(data)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return served, refusal(resp, data, t.Now(), u.Host, write)
	}
	if readErr != nil || len(data) > replyLimit {
		return served, &remote.Error{Kind: lost, Host: u.Host, Msg: "the answer of RouterOS was incomplete or too large"}
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return served, &remote.Error{Kind: lost, Host: u.Host, Msg: "the answer of RouterOS was not what its REST API documents"}
	}
	return served, nil
}

// refusal classifies an error answer. The wording of the router selects one of
// these sentences and is never passed on.
func refusal(resp *http.Response, data []byte, now time.Time, host string, write bool) error {
	var reply struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
	}
	isJSON := json.Unmarshal(data, &reply) == nil
	said := func(text string) bool { return strings.Contains(reply.Detail+"\n"+reply.Message, text) }
	switch {
	case resp.StatusCode == http.StatusForbidden && !isJSON:
		return cause.With(remote.Errorf(remote.Terminal, "RouterOS answers without its REST API"), cause.RouterOSRESTOff, nil)
	case said("not allowed (9)"), said("not enough permissions (9)"):
		// Refused before anything ran.
		return cause.With(remote.Errorf(remote.Terminal, "RouterOS refused the request: the user lacks a policy"), cause.RouterOSPermissionMissing, nil)
	case resp.StatusCode == http.StatusBadRequest && said("no such command or directory"):
		return remote.Missing(remote.Terminal, "RouterOS does not have this menu")
	case said("Session closed"):
		// The router gave up waiting after 60 seconds. The command may have run.
		kind := remote.Retryable
		if write {
			kind = remote.Unknown
		}
		return &remote.Error{Kind: kind, Host: host, Msg: "RouterOS closed the session before it answered"}
	}
	err := remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), now, host, "RouterOS REST API", write)
	// Only the sentence above says that a menu does not exist. A 404 does not.
	err.Missing = false
	return err
}

// list reads the records of a menu. A menu without records answers with one
// object, which is returned as the only record. Without properties it asks for
// complete records.
func list(ctx context.Context, t adapters.Target, menu string, filter url.Values, properties ...string) ([]record, string, error) {
	query := url.Values{}
	if len(properties) > 0 {
		query.Set(".proplist", strings.Join(properties, ","))
	}
	for name, values := range filter {
		query[name] = values
	}
	var raw json.RawMessage
	served, err := exchange(ctx, t, http.MethodGet, menu, query, nil, &raw)
	if err != nil {
		return nil, served, err
	}
	var many []record
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		err = json.Unmarshal(raw, &many)
	} else {
		var one record
		if err = json.Unmarshal(raw, &one); err == nil {
			many = []record{one}
		}
	}
	if err != nil {
		return nil, served, remote.Errorf(remote.Retryable, "the answer of RouterOS was not what its REST API documents")
	}
	return many, served, nil
}

// one reads a menu without records.
func one(ctx context.Context, t adapters.Target, menu string, properties ...string) (record, error) {
	all, _, err := list(ctx, t, menu, nil, properties...)
	if err != nil {
		return nil, err
	}
	if len(all) != 1 {
		return nil, remote.Errorf(remote.Retryable, "the answer of RouterOS was not what its REST API documents")
	}
	return all[0], nil
}
