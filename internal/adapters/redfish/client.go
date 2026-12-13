package redfish

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	rootPath        = "/redfish/v1/"
	managersPath    = "/redfish/v1/Managers"
	certServicePath = "/redfish/v1/CertificateService"
	replacePath     = certServicePath + "/Actions/CertificateService.ReplaceCertificate"
	resetSuffix     = "/Actions/Manager.Reset"
	maxResponse     = 2 << 20
)

var (
	resourceID  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	serviceUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

type client struct {
	target    adapters.Target
	origin    *url.URL
	http      http.Client
	endpoint  adapters.Endpoint
	profile   profile
	managerID string
}

func connect(t adapters.Target) (*client, error) {
	u, err := url.Parse(t.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || t.HTTP == nil || t.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "invalid guarded Redfish connection")
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, remote.Errorf(remote.Terminal, "invalid Redfish management port")
		}
	}
	host := u.Hostname()
	c := &client{target: t, origin: u, http: *t.HTTP, endpoint: adapters.Endpoint{Host: host, Port: port, SNI: host}}
	c.http.Jar = nil
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

type response struct {
	peer   string
	status int
}

type link struct {
	ID string `json:"@odata.id"`
}

type collection struct {
	Members []link `json:"Members"`
	Next    string `json:"Members@odata.nextLink"`
}

type action struct {
	Target           string   `json:"target"`
	ResetTypes       []string `json:"ResetType@Redfish.AllowableValues"`
	CertificateTypes []string `json:"CertificateType@Redfish.AllowableValues"`
}

type manager struct {
	id      string
	actions map[string]action
}

func managerPath(id string) string { return managersPath + "/" + id }

func (c *client) identity(ctx context.Context) (string, error) {
	var root struct {
		UUID     string `json:"UUID"`
		Managers link   `json:"Managers"`
	}
	if _, err := c.call(ctx, http.MethodGet, rootPath, nil, &root); err != nil {
		return "", err
	}
	id := strings.ToLower(root.UUID)
	if !strings.EqualFold(root.Managers.ID, managersPath) || !serviceUUID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" {
		return "", remote.Errorf(remote.Terminal, "Redfish did not report a valid service UUID and Managers collection")
	}
	return id, nil
}

func (c *client) localManager(ctx context.Context, expected string) (manager, error) {
	var listed collection
	if _, err := c.call(ctx, http.MethodGet, managersPath, nil, &listed); err != nil {
		return manager{}, err
	}
	if len(listed.Members) == 0 && listed.Next == "" {
		return manager{}, nil
	}
	if len(listed.Members) != 1 || listed.Next != "" {
		return manager{}, remote.Errorf(remote.Conflict, "the Redfish service does not identify a single local BMC")
	}
	id, ok := under(listed.Members[0].ID, managersPath)
	if !ok || !resourceID.MatchString(id) {
		return manager{}, remote.Errorf(remote.Conflict, "the Redfish manager path is outside the allowlist")
	}
	if expected != "" && id != expected {
		return manager{}, nil
	}
	var result struct {
		ID      string            `json:"Id"`
		Type    string            `json:"ManagerType"`
		Actions map[string]action `json:"Actions"`
	}
	res, err := c.call(ctx, http.MethodGet, managerPath(id), nil, &result)
	if res.status == http.StatusNotFound {
		return manager{}, nil
	}
	if err != nil {
		return manager{}, err
	}
	if result.ID != id || result.Type != "BMC" {
		return manager{}, remote.Errorf(remote.Conflict, "the Redfish resource does not identify the selected BMC")
	}
	return manager{id: id, actions: result.Actions}, nil
}

func certificateCollection(id string) string {
	return managerPath(id) + "/NetworkProtocol/HTTPS/Certificates"
}

func (c *client) certificate(ctx context.Context, m manager) (selection, error) {
	path := certificateCollection(m.id)
	var certificates collection
	res, err := c.call(ctx, http.MethodGet, path, nil, &certificates)
	if res.status == http.StatusNotFound {
		return selection{}, nil
	}
	if err != nil {
		return selection{}, err
	}
	if len(certificates.Members) == 0 && certificates.Next == "" {
		return selection{}, nil
	}
	if len(certificates.Members) != 1 || certificates.Next != "" {
		return selection{}, remote.Errorf(remote.Conflict, "the BMC does not report a unique HTTPS certificate")
	}
	certID, ok := under(certificates.Members[0].ID, path)
	if !ok || !resourceID.MatchString(certID) {
		return selection{}, remote.Errorf(remote.Conflict, "the Redfish certificate path is outside the allowlist")
	}
	path += "/" + certID
	var result struct {
		ID   string `json:"@odata.id"`
		Cert string `json:"CertificateString"`
	}
	res, err = c.call(ctx, http.MethodGet, path, nil, &result)
	if res.status == http.StatusNotFound {
		return selection{}, nil
	}
	if err != nil {
		return selection{}, err
	}
	bundle, err := pki.ParseBundle([]byte(result.Cert))
	returnedID, sameLocation := under(result.ID, certificateCollection(m.id))
	if err != nil || !sameLocation || returnedID != certID {
		return selection{}, remote.Errorf(remote.Conflict, "Redfish did not return the requested HTTPS certificate")
	}
	return selection{leaf: bundle.Leaf, path: path, peer: res.peer}, nil
}

func under(path, parent string) (string, bool) {
	prefix := parent + "/"
	if len(path) <= len(prefix) || !strings.EqualFold(path[:len(prefix)], prefix) {
		return "", false
	}
	return path[len(prefix):], true
}

func (c *client) replacement(ctx context.Context, p profile, id string) (path, certType string, err error) {
	expected := p.path(id, p.action)
	var service struct {
		Actions map[string]action `json:"Actions"`
	}
	if _, err := c.call(ctx, http.MethodGet, p.path(id, p.resource), nil, &service); err != nil {
		return "", "", err
	}
	advertised := service.Actions[p.actionName]
	if p.action == "" || !strings.EqualFold(advertised.Target, expected) {
		return "", "", remote.Errorf(remote.Terminal, "the BMC did not advertise the approved ReplaceCertificate action")
	}
	if slices.Contains(advertised.CertificateTypes, "PEMchain") {
		return expected, "PEMchain", nil
	}
	return expected, "PEM", nil
}
