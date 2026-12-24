package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func customPath(p product, node string) string {
	path := certificateRoot(node) + "custom"
	if p == mail {
		path += "/api"
	}
	return path
}

// allowedWrite is checked immediately before sending a certificate mutation.
// Backup Server and Mail Gateway generate an unknown key when removing the
// current certificate, so their removals are outside this allowlist.
func allowedWrite(p product, node, method, path string) bool {
	if !nodeName.MatchString(node) || path != customPath(p, node) {
		return false
	}
	return method == http.MethodPost || (p == ve && method == http.MethodDelete)
}

func (c *client) write(ctx context.Context, node, method, path, contentType string, body []byte) error {
	if !allowedWrite(c.product, node, method, path) {
		return remote.Errorf(remote.Terminal, "Proxmox certificate write path refused")
	}
	query := ""
	if method == http.MethodDelete {
		query = "restart=1"
	}
	return c.request(ctx, method, path, query, contentType, body, true, nil)
}

func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, req adapters.Request) error {
	name, err := a.Stage(ctx, t, req)
	if err != nil {
		return err
	}
	if change.To != name || !validFingerprint(change.From) {
		return remote.Errorf(remote.Terminal, "the Proxmox change does not match the delivery plan")
	}
	key, err := pki.ParsePKCS8(req.Key)
	if err != nil || pki.KeyMatchesCertificate(key, req.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "the Proxmox certificate private key does not match the leaf")
	}
	c, node, ep, err := a.binding(ctx, t, b)
	if err != nil {
		return err
	}
	if req.Endpoint == nil || *req.Endpoint != *ep {
		return remote.Errorf(remote.Conflict, "the Proxmox HTTPS endpoint changed after planning")
	}
	if err := c.checkACMERenewal(ctx, node); err != nil {
		return err
	}
	selected, _, err := c.certificates(ctx, node)
	if err != nil {
		return err
	}
	if selected.Fingerprint == name && !change.RepairChain {
		return nil
	}
	if selected.Fingerprint != change.From || (change.FromFingerprint != "" && selected.Fingerprint != change.FromFingerprint) {
		return remote.Errorf(remote.Conflict, "the Proxmox certificate changed after planning")
	}
	var body []byte
	contentType := "application/x-www-form-urlencoded"
	if a.product == backup {
		contentType = "application/json"
		// PBS reloads on upload; the force/restart fields in its schema
		// are for compatibility and ignored.
		body, err = json.Marshal(struct {
			Certificates string `json:"certificates"`
			Key          string `json:"key"`
		}{string(req.Bundle.PEM()), string(req.Key.Reveal())})
		if err != nil {
			return remote.Errorf(remote.Terminal, "could not encode the Proxmox certificate upload")
		}
	} else {
		body = []byte(url.Values{
			"certificates": {string(req.Bundle.PEM())}, "key": {string(req.Key.Reveal())},
			"force": {"1"}, "restart": {"1"},
		}.Encode())
	}
	defer clear(body)
	return c.write(ctx, node, http.MethodPost, customPath(a.product, node), contentType, body)
}

func (a *VE) RestoreFactory(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, expected adapters.FactoryCertificate) error {
	c, node, _, err := a.binding(ctx, t, b)
	if err != nil {
		return err
	}
	selected, factory, err := c.certificates(ctx, node)
	if err != nil {
		return err
	}
	current := factory.factory()
	if current == nil || change.To != expected.Selection || current.Selection != expected.Selection ||
		!bytes.Equal(current.DER, expected.DER) || !t.Now().Before(expected.NotAfter) {
		return remote.Errorf(remote.Conflict, "the planned Proxmox factory certificate is unavailable or has changed")
	}
	if selected.Filename == factory.Filename {
		return nil
	}
	if selected.Fingerprint != change.From {
		return remote.Errorf(remote.Conflict, "the Proxmox certificate changed after delivery")
	}
	return c.write(ctx, node, http.MethodDelete, customPath(ve, node), "", nil)
}
