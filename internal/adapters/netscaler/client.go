package netscaler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const apiRoot = "/nitro/v1/config/"
const sslDir = "/nsconfig/ssl"
const maxReply = 4 << 20

var resourceName = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$")
var objectName = regexp.MustCompile("^[a-f0-9]{64}(-[a-f0-9]{32})?$")
var managedFile = regexp.MustCompile("^vn-[a-f0-9]{32}\\.(crt|key|chain)$")
var managedCA = regexp.MustCompile("^vnca-[a-f0-9]{32}$")

type client struct {
	target         adapters.Target
	origin         *url.URL
	http           http.Client
	user, password string
}

func connect(t adapters.Target) (*client, error) {
	base, err := url.Parse(t.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.Path != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "invalid guarded NetScaler connection")
	}
	user, password, ok := strings.Cut(string(t.Token.Reveal()), ":")
	if !ok || !resourceName.MatchString(user) || password == "" || len(password) > 1024 ||
		strings.ContainsFunc(password, func(r rune) bool { return r < 32 || r == 127 }) {
		return nil, remote.Errorf(remote.Terminal, "the NetScaler credential must be username:password")
	}
	c := &client{target: t, origin: base, http: *t.HTTP, user: user, password: password}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func (c *client) request(ctx context.Context, method, path string, query string, body []byte, out any) (bool, error) {
	u := *c.origin
	u.Path, u.RawQuery = apiRoot+path, query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return false, remote.Errorf(remote.Terminal, "could not build the NITRO request")
	}
	req.GetBody = nil
	req.Header.Set("X-NITRO-USER", c.user)
	req.Header.Set("X-NITRO-PASS", c.password)
	req.Header.Set("Accept", "application/json")
	writing := method != http.MethodGet
	kind := remote.Retryable
	if writing {
		kind = remote.Unknown
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return false, remote.Errorf(kind, "the NITRO request did not complete")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden ||
		res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
		return false, remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), c.target.Now(), c.origin.Host, "NetScaler NITRO", writing)
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return false, remote.Errorf(kind, "NITRO unexpectedly returned a redirect")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	defer clear(raw)
	if err != nil || len(raw) > maxReply {
		return false, remote.Errorf(kind, "the NITRO response could not be read")
	}
	var envelope struct {
		Code int `json:"errorcode"`
	}
	if !writing && res.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if len(raw) != 0 && json.Unmarshal(raw, &envelope) != nil {
		return false, remote.Errorf(kind, "the NITRO response was invalid")
	}
	if !writing && (envelope.Code == 258 || path == "systemfile" && envelope.Code == 1155) {
		return false, nil
	}
	if res.StatusCode == http.StatusConflict || envelope.Code == 273 {
		return false, remote.Errorf(remote.Conflict, "the NITRO resource already exists or could not be changed")
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || envelope.Code != 0 {
		return false, remote.Errorf(remote.Terminal, "NITRO refused the operation (HTTP %d, code %d)", res.StatusCode, envelope.Code)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return false, remote.Errorf(kind, "the NITRO response did not contain valid resource data")
	}
	return true, nil
}

type fileRow struct {
	Name     string `json:"filename"`
	Location string `json:"filelocation"`
	Encoding string `json:"fileencoding"`
	Content  string `json:"filecontent"`
}

func (c *client) file(ctx context.Context, name string) ([]byte, bool, error) {
	if !resourceName.MatchString(name) {
		return nil, false, remote.Errorf(remote.Terminal, "invalid NetScaler SSL filename")
	}
	var res struct {
		Files []fileRow `json:"systemfile"`
	}
	found, err := c.request(ctx, http.MethodGet, "systemfile", "args=filename:"+url.QueryEscape(name)+",filelocation:"+sslDir, nil, &res)
	if err != nil || !found {
		return nil, false, err
	}
	if res.Files == nil {
		return nil, false, remote.Errorf(remote.Retryable, "NITRO omitted the SSL file result")
	}
	if len(res.Files) == 0 {
		return nil, false, nil
	}
	if len(res.Files) != 1 || res.Files[0].Name != name || res.Files[0].Location != sslDir ||
		!strings.EqualFold(res.Files[0].Encoding, "BASE64") || res.Files[0].Content == "" {
		return nil, false, remote.Errorf(remote.Conflict, "NITRO returned a different or unsupported SSL file")
	}
	data, err := base64.StdEncoding.DecodeString(res.Files[0].Content)
	if err != nil {
		return nil, false, remote.Errorf(remote.Retryable, "NITRO returned invalid SSL file data")
	}
	return data, true, nil
}

// A directory listing provides file metadata without downloading any file.
func (c *client) keyExists(ctx context.Context, name string) (bool, error) {
	var res struct {
		Files []struct {
			Name     string          `json:"filename"`
			Location string          `json:"filelocation"`
			Size     *int64          `json:"filesize"`
			Content  json.RawMessage `json:"filecontent"`
		} `json:"systemfile"`
	}
	defer func() {
		for _, file := range res.Files {
			clear(file.Content)
		}
	}()
	found, err := c.request(ctx, http.MethodGet, "systemfile", "args=filelocation:"+sslDir+"&attrs=filename,filelocation,filesize", nil, &res)
	if err != nil {
		return false, err
	}
	if !found || res.Files == nil {
		return false, remote.Errorf(remote.Retryable, "NITRO did not report the SSL directory metadata")
	}
	for _, file := range res.Files {
		content := bytes.TrimSpace(file.Content)
		if len(content) != 0 && !bytes.Equal(content, []byte("\"\"")) && !bytes.Equal(content, []byte("null")) {
			return false, cause.With(remote.Errorf(remote.Conflict, "NetScaler firmware returned file contents despite the directory metadata projection"),
				cause.NetScalerDirectoryContents, nil)
		}
	}
	for _, file := range res.Files {
		if file.Name == name && file.Location == sslDir && (file.Size == nil || *file.Size > 0) {
			return true, nil
		}
	}
	return false, nil
}

// NITRO builds differ in how they envelope singleton resources.
type nitroRows[T any] []T

func (r *nitroRows[T]) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '{' {
		var row T
		if err := json.Unmarshal(data, &row); err != nil {
			return err
		}
		*r = []T{row}
		return nil
	}
	return json.Unmarshal(data, (*[]T)(r))
}
