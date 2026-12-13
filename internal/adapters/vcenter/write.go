package vcenter

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func allowedWrite(method, path string) bool {
	return method == http.MethodPut && path == tlsPath
}

func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, req adapters.Request) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	name, err := a.Stage(ctx, t, req)
	if err != nil {
		return err
	}
	if change.To != name || !fingerprint(change.From) {
		return remote.Errorf(remote.Terminal, "the vCenter replacement does not match the delivery plan")
	}
	key, err := pki.ParsePKCS8(req.Key)
	if err != nil || pki.KeyMatchesCertificate(key, req.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "the vCenter private key does not match the certificate")
	}
	c, err := openSession(ctx, t)
	if err != nil {
		return err
	}
	defer c.close(ctx)
	if req.Endpoint == nil || *req.Endpoint != c.endpoint {
		return remote.Errorf(remote.Conflict, "the vCenter HTTPS endpoint changed after planning")
	}
	certPEM, rootPEM, err := c.deliveryChain(ctx, req.Bundle)
	if err != nil {
		return err
	}
	cur, served, err := c.machineCertificate(ctx)
	if err != nil {
		return err
	}
	if cur == nil {
		return missing()
	}
	current := pki.Fingerprint(cur)
	if current == name {
		return nil
	}
	if current != change.From || change.FromFingerprint != "" && current != change.FromFingerprint {
		return remote.Errorf(remote.Conflict, "the vCenter Machine SSL certificate changed after planning")
	}
	if served != current && served != name {
		return remote.Errorf(remote.Conflict, "the vCenter HTTPS peer does not serve the selected Machine SSL certificate")
	}
	if change.Restoring {
		if err := checkHostname(req.Bundle.Leaf, c.endpoint.Host); err != nil {
			return err
		}
	} else if err := checkNames(req.Bundle.Leaf, cur, c.endpoint.Host); err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
		Root string `json:"root_cert,omitempty"`
	}{certPEM, string(req.Key.Reveal()), rootPEM})
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not encode the vCenter replacement")
	}
	defer clear(body)
	_, err = c.call(ctx, http.MethodPut, tlsPath, body, nil)
	return err
}

// vCenter schedules service activation inside the documented PUT. The apply
// step can observe it, and deliberately has no second device mutation.
func (*Adapter) Apply(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return remote.Errorf(remote.Unknown, "vCenter activation requires certificate read-back")
}

func (*Adapter) CaptureApply(_ context.Context, t adapters.Target, _ adapters.Binding, _ adapters.Change) (json.RawMessage, error) {
	return json.Marshal(t.Now().Add(10 * time.Minute))
}

func (a *Adapter) Applied(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (bool, error) {
	if !fingerprint(change.To) {
		return false, remote.Errorf(remote.Terminal, "vCenter apply requires the expected Machine SSL fingerprint")
	}
	_, cert, served, err := a.read(ctx, t, b)
	if err != nil {
		return false, err
	}
	if cert == nil {
		return false, missing()
	}
	if pki.Fingerprint(cert) != change.To {
		return false, remote.Errorf(remote.Conflict, "the selected vCenter certificate changed before apply")
	}
	if served == change.To {
		return true, nil
	}
	var until time.Time
	if json.Unmarshal(change.ApplyEvidence, &until) == nil && t.Now().Before(until) {
		return false, remote.Errorf(remote.Retryable, "vCenter has not yet activated the selected Machine SSL certificate")
	}
	return false, nil
}
