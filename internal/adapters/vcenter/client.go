package vcenter

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	httpGet      = http.MethodGet
	identityPath = "/sdk/vim25/8.0.1.0/ServiceInstance/ServiceInstance/content"
	sessionPath  = "/api/session"
	tlsPath      = "/api/vcenter/certificate-management/vcenter/tls"
	rootsPath    = "/api/vcenter/certificate-management/vcenter/trusted-root-chains"
	maxResponse  = 2 << 20
)

var (
	instanceUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	opaqueID     = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9._:-]{0,255}$`)
	tokenID      = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,256}$`)
)

type client struct {
	target   adapters.Target
	origin   *url.URL
	http     http.Client
	endpoint adapters.Endpoint
	session  string
	peer     *x509.Certificate
}

func connect(t adapters.Target) (*client, error) {
	base, err := url.Parse(t.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.Path != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" ||
		t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "invalid guarded vCenter connection")
	}
	port := 443
	if base.Port() != "" {
		port, err = strconv.Atoi(base.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, remote.Errorf(remote.Terminal, "invalid vCenter management port")
		}
	}
	host := base.Hostname()
	c := &client{target: t, origin: base, http: *t.HTTP, endpoint: adapters.Endpoint{Host: host, Port: port, SNI: host}}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func (c *client) machineCertificate(ctx context.Context) (*x509.Certificate, string, error) {
	var info struct {
		Cert string `json:"cert"`
	}
	peer, err := c.call(ctx, httpGet, tlsPath, nil, &info)
	if err != nil || peer == "" {
		return nil, "", err
	}
	bundle, err := pki.ParseBundle([]byte(info.Cert))
	if err != nil {
		return nil, "", remote.Errorf(remote.Terminal, "vCenter did not return a parseable Machine SSL certificate")
	}
	return bundle.Leaf, peer, nil
}
