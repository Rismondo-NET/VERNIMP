package f5

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	profileRoot = "/mgmt/tm/ltm/profile/client-ssl"
	certRoot    = "/mgmt/tm/sys/file/ssl-cert"
	keyRoot     = "/mgmt/tm/sys/file/ssl-key"
	uploadRoot  = "/mgmt/shared/file-transfer/uploads/"
	uploadDir   = "/var/config/rest/downloads/"
	maxReply    = 4 << 20
	maxUpload   = 512 << 10
)

var component = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}$")
var objectName = regexp.MustCompile("^vn-[a-f0-9]{64}(-[a-f0-9]{32})?$")
var managedFile = regexp.MustCompile("^vn-[a-f0-9]{64}(-[a-f0-9]{32})?\\.(crt|key|chain\\.crt)$")
var hex256 = regexp.MustCompile("^[a-f0-9]{64}$")
var uploadName = regexp.MustCompile("^vn-upload-[a-f0-9]{64}\\.(crt|key|chain\\.crt)$")

type client struct {
	target                    adapters.Target
	origin                    *url.URL
	http                      http.Client
	partition, user, password string
}

func connect(t adapters.Target) (*client, error) {
	base, err := url.Parse(t.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.Path != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "invalid guarded BIG-IP connection")
	}
	partition, auth, _ := strings.Cut(string(t.Token.Reveal()), ":")
	user, password, ok := strings.Cut(auth, ":")
	if !ok || !component.MatchString(partition) || !component.MatchString(user) || password == "" ||
		len(password) > 1024 || strings.ContainsFunc(password, func(r rune) bool { return r < 32 || r == 127 }) {
		return nil, remote.Errorf(remote.Terminal, "the BIG-IP credential must be partition:username:password")
	}
	c := &client{target: t, origin: base, http: *t.HTTP, partition: partition, user: user, password: password}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func (c *client) request(ctx context.Context, method, path string, args url.Values, body []byte, contentRange string) ([]byte, bool, error) {
	u := *c.origin
	u.Path, u.RawQuery = path, args.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, remote.Errorf(remote.Terminal, "could not build the BIG-IP request")
	}
	req.SetBasicAuth(c.user, c.password)
	req.GetBody = nil
	writing := method != http.MethodGet
	kind := remote.Retryable
	if writing {
		kind = remote.Unknown
		req.Header.Set("Content-Type", "application/json")
	}
	if contentRange != "" {
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Content-Range", contentRange)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, false, remote.Errorf(kind, "the BIG-IP request did not complete")
	}
	defer res.Body.Close()
	switch {
	case writing && res.StatusCode == http.StatusAccepted:
		return nil, false, remote.Errorf(remote.Unknown, "BIG-IP accepted the request without confirming completion")
	case res.StatusCode == http.StatusNotFound && !writing:
		return nil, false, nil
	case writing && res.StatusCode == http.StatusConflict && res.Header.Get("Retry-After") != "":
		return nil, false, remote.FromStatus(http.StatusTooManyRequests, res.Header.Get("Retry-After"), c.target.Now(), c.origin.Host, "BIG-IP iControl REST", true)
	case res.StatusCode == http.StatusConflict:
		return nil, false, remote.Errorf(remote.Conflict, "the BIG-IP resource is in conflict")
	case res.StatusCode == http.StatusLocked:
		return nil, false, remote.Errorf(remote.Retryable, "the BIG-IP resource is busy")
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return nil, false, remote.Errorf(kind, "BIG-IP unexpectedly returned a redirect")
	case res.StatusCode < 200 || res.StatusCode >= 300:
		return nil, false, remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), c.target.Now(), c.origin.Host, "BIG-IP iControl REST", writing)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil || len(raw) > maxReply {
		clear(raw)
		return nil, false, remote.Errorf(kind, "the BIG-IP response could not be read")
	}
	return raw, true, nil
}

func (c *client) get(ctx context.Context, path string, args url.Values, value any) (bool, error) {
	raw, found, err := c.request(ctx, http.MethodGet, path, args, nil, "")
	defer clear(raw)
	if err != nil || !found {
		return false, err
	}
	if json.Unmarshal(raw, value) != nil {
		return false, remote.Errorf(remote.Retryable, "the BIG-IP resource response was invalid")
	}
	return true, nil
}

func ref(partition, name string) string { return "/" + partition + "/" + name }

func splitRef(value string) (string, string, bool) {
	p, n, ok := strings.Cut(strings.TrimPrefix(value, "/"), "/")
	return p, n, ok && strings.HasPrefix(value, "/") && component.MatchString(p) && component.MatchString(n)
}

func inPartition(value, partition string, allowCommon bool) bool {
	p, _, ok := splitRef(value)
	return ok && (p == partition || allowCommon && p == "Common")
}

func profilePath(partition, name string) string { return profileRoot + "/~" + partition + "~" + name }

func itemPath(root, partition, name string) string { return root + "/~" + partition + "~" + name }
