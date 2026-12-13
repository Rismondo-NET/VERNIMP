package redfish

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func allowedWrite(p profile, id, method, path string) bool {
	if method != http.MethodPost || !resourceID.MatchString(id) {
		return false
	}
	return p.action != "" && path == p.path(id, p.action) ||
		p.reset == "GracefulRestart" && path == managerPath(id)+resetSuffix
}

func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, req adapters.Request) error {
	name, err := a.Stage(ctx, t, req)
	if err != nil {
		return err
	}
	if change.To != name || !fingerprint(change.From) {
		return remote.Errorf(remote.Terminal, "the Redfish replacement does not match the delivery plan")
	}
	key, err := pki.ParsePKCS8(req.Key)
	if err != nil || pki.KeyMatchesCertificate(key, req.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "the Redfish private key does not match the certificate")
	}
	c, p, m, active, err := a.read(ctx, t, b)
	if err != nil {
		return err
	}
	if req.Endpoint == nil || *req.Endpoint != c.endpoint {
		return remote.Errorf(remote.Conflict, "the Redfish HTTPS endpoint changed after planning")
	}
	if active.leaf == nil {
		return missing()
	}
	fp := pki.Fingerprint(active.leaf)
	if fp == name {
		return nil
	}
	if fp != change.From || change.FromFingerprint != "" && fp != change.FromFingerprint {
		return remote.Errorf(remote.Conflict, "the Redfish HTTPS certificate changed after planning")
	}
	if fp != active.peer && active.peer != name {
		return remote.Errorf(remote.Conflict, "the Redfish HTTPS peer does not serve the selected certificate")
	}
	path, certType, err := c.replacement(ctx, p, m.id)
	if err != nil {
		return err
	}
	if p.reset != "" && !m.allowsReset(p.reset) {
		return remote.Errorf(remote.Terminal, "the BMC did not advertise the required Manager.Reset action")
	}
	keyPEM := string(req.Key.Reveal())
	pem := string(pki.EncodeCertificatesPEM(req.Bundle.Leaf)) + keyPEM
	if certType == "PEMchain" {
		pem = keyPEM + string(req.Bundle.PEM())
	}
	data := map[string]any{"CertificateString": pem, "CertificateType": certType, "CertificateUri": link{ID: active.path}}
	if p.oemBodyField != "" {
		data = map[string]any{p.oemBodyField: pem}
	}
	body, err := json.Marshal(data)
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not encode the Redfish replacement")
	}
	defer clear(body)
	_, err = c.call(ctx, http.MethodPost, path, body, nil)
	return err
}

func (a *Adapter) CaptureApply(_ context.Context, t adapters.Target, _ adapters.Binding, _ adapters.Change) (json.RawMessage, error) {
	return json.Marshal(t.Now().Add(5 * time.Minute))
}

func (a *Adapter) Applied(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (bool, error) {
	_, _, _, active, err := a.read(ctx, t, b)
	if err := selectedForApply(active, change, err); err != nil {
		return false, err
	}
	if active.peer == change.To {
		return true, nil
	}
	// With no explicit reset action, the replacement itself must activate the
	// certificate. A reset that is already journaled may need time to finish.
	var until time.Time
	if json.Unmarshal(change.ApplyEvidence, &until) == nil && t.Now().Before(until) {
		return false, remote.Errorf(remote.Retryable, "the BMC has not yet activated the selected HTTPS certificate")
	}
	return false, nil
}

func (a *Adapter) Apply(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	if a.ApplyObserveOnly(b) {
		return remote.Errorf(remote.Unknown, "the replacement requires certificate activation read-back")
	}
	c, p, m, active, err := a.read(ctx, t, b)
	if err := selectedForApply(active, change, err); err != nil {
		return err
	}
	if active.peer == change.To {
		return nil
	}
	if !m.allowsReset(p.reset) {
		return remote.Errorf(remote.Conflict, "the BMC did not advertise the approved HTTPS activation action")
	}
	// A third identity on the wire is drift. Reset only the manager whose
	// listener still presents the selection that the deployer replaced.
	if !fingerprint(change.From) || active.peer != change.From {
		return remote.Errorf(remote.Conflict, "the BMC is serving an unexpected certificate before reset")
	}
	body, err := json.Marshal(struct {
		ResetType string `json:"ResetType"`
	}{p.reset})
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not encode the Redfish Manager.Reset request")
	}
	if _, err := c.call(ctx, http.MethodPost, managerPath(m.id)+resetSuffix, body, nil); err != nil {
		return err
	}
	return remote.Errorf(remote.Unknown, "the BMC accepted reset; its HTTPS certificate needs read-back")
}

func selectedForApply(active selection, change adapters.Change, err error) error {
	if err != nil {
		return err
	}
	if active.leaf == nil {
		return missing()
	}
	if !fingerprint(change.To) || pki.Fingerprint(active.leaf) != change.To {
		return remote.Errorf(remote.Conflict, "the selected Redfish HTTPS certificate changed before apply")
	}
	return nil
}
