package flytimp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	pfxLimit    = 1 << 20
	deployments = "/deployments" // below the path of the product
)

// deployment is the console's record of one delivery.
type deployment struct {
	ID          string `json:"deploymentId"`
	State       string `json:"state"`
	Code        string `json:"code"`
	Fingerprint string `json:"fingerprint"`
}

const (
	stateInstalling = "installing"
	stateInstalled  = "installed"
	stateRestored   = "restored"
	stateFailed     = "failed"
)

// Upload implements adapters.AtomicBindingAdapter. change.OperationID is the
// deployment ID, so a repeat of the same delivery is never installed twice.
func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, req adapters.Request) error {
	name, err := a.Stage(ctx, t, req)
	if err != nil {
		return err
	}
	if change.To != name || change.From == "" || !validUUID(change.OperationID) {
		return remote.Errorf(remote.Terminal, "the %s change does not match the delivery plan", a.p.name)
	}
	c, p, err := a.console(ctx, t, []adapters.Binding{b})
	if err != nil {
		return err
	}
	if req.Endpoint == nil || *req.Endpoint != c.endpoint {
		return remote.Errorf(remote.Conflict, "the %s address changed after planning", c.p.name)
	}
	if p.fingerprint == name {
		return nil
	}
	if p.fingerprint != change.From || (change.FromFingerprint != "" && p.fingerprint != change.FromFingerprint) {
		return c.changed(p.fingerprint)
	}
	if err := c.notDirect(p); err != nil {
		return err
	}
	password, err := randomPassword()
	if err != nil {
		return err
	}
	defer password.Zero()
	body, err := c.deliveryBody(change, req, password)
	if err != nil {
		return err
	}
	var d deployment
	refused, err := c.call(ctx, http.MethodPost, c.p.path+deployments, body, &d)
	if err != nil {
		return err
	}
	if refused != nil {
		if bytes.Contains([]byte(refused.reason), password.Reveal()) {
			refused.reason = ""
		}
		return c.refusedWrite(refused, p)
	}
	outcome, err := c.outcome(d, change)
	switch {
	case remote.KindOf(err) == remote.Retryable:
		// Accepted, not finished: only the outcome may be asked for now.
		return cause.With(remote.Errorf(remote.Unknown, "%s is still installing the certificate", c.p.name), c.p.cause(cause.FLYTIMPInstalling), map[string]any{"endpoint": c.host})
	case err != nil:
		return remote.New(remote.Unknown, c.p.name+" did not confirm the delivery", err)
	case outcome.Failure == nil || outcome.Undone:
		return outcome.Failure
	}
	// Nothing says which certificate FLYTIMP uses now, so this is no refusal.
	return remote.New(remote.Unknown, c.p.name+" could not finish the delivery", outcome.Failure)
}

// UploadOutcome implements adapters.UploadOutcomeAdapter.
func (a *Adapter) UploadOutcome(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (adapters.UploadOutcome, error) {
	var none adapters.UploadOutcome
	if err := a.CheckBinding(b); err != nil {
		return none, err
	}
	if !validUUID(change.OperationID) {
		return none, remote.Errorf(remote.Terminal, "the %s deployment ID is missing", a.p.name)
	}
	c, err := a.connect(t)
	if err != nil {
		return none, err
	}
	var d deployment
	refused, err := c.call(ctx, http.MethodGet, c.p.path+deployments+"/"+change.OperationID, nil, &d)
	if err != nil {
		return none, err
	}
	if refused != nil {
		if refused.status == http.StatusNotFound && refused.code == "DEPLOYMENT_NOT_FOUND" {
			return none, nil
		}
		return none, c.failure(refused, actionRead, false)
	}
	return c.outcome(d, change)
}

// outcome reads one deployment record. An error means the record does not say
// how this delivery ended; a retryable one that FLYTIMP is still at work.
func (c *client) outcome(d deployment, change adapters.Change) (adapters.UploadOutcome, error) {
	var none adapters.UploadOutcome
	if d.ID != change.OperationID {
		return none, remote.Errorf(remote.Retryable, "%s answered with another deployment", c.p.name)
	}
	if d.Fingerprint != change.To {
		return none, c.conflict()
	}
	evidence := map[string]any{"endpoint": c.host}
	if codeText.MatchString(d.Code) {
		evidence["code"] = d.Code
	}
	switch d.State {
	case stateInstalled:
		return adapters.UploadOutcome{Ended: true}, nil
	case stateRestored:
		return adapters.UploadOutcome{Ended: true, Undone: true, Failure: cause.With(
			remote.Errorf(remote.Terminal, "%s put the previous certificate back", c.p.name), c.p.cause(cause.FLYTIMPCertificateRestored), evidence)}, nil
	case stateFailed:
		return adapters.UploadOutcome{Ended: true, Failure: cause.With(
			remote.Errorf(remote.Terminal, "%s could not say which certificate it uses", c.p.name), c.p.cause(cause.FLYTIMPCertificateUncertain), evidence)}, nil
	case stateInstalling:
		return none, cause.With(&remote.Error{Kind: remote.Retryable, Host: c.host, Msg: c.p.name + " is still installing the certificate"},
			c.p.cause(cause.FLYTIMPInstalling), evidence)
	}
	return none, remote.Errorf(remote.Retryable, "%s reported an unknown deployment state", c.p.name)
}

func (c *client) changed(served string) error {
	return cause.With(remote.Errorf(remote.Conflict, "the %s certificate changed after planning", c.p.name),
		c.p.cause(cause.FLYTIMPCertificateChanged), map[string]any{"endpoint": c.host, "servedFingerprint": served})
}

func (c *client) conflict() error {
	return cause.With(remote.Errorf(remote.Conflict, "the %s deployment ID belongs to another certificate", c.p.name),
		c.p.cause(cause.FLYTIMPDeploymentConflict), map[string]any{"endpoint": c.host})
}

// refusedWrite tells the refusals of a delivery apart. FLYTIMP sends every
// one of these codes before it changes anything.
func (c *client) refusedWrite(r *refusal, p platform) error {
	at := map[string]any{"endpoint": c.host}
	// Host makes the engine wait longer between attempts, as for any answer
	// that says the system is reachable but not ready.
	wait := func(code, msg string) error {
		return cause.With(&remote.Error{Kind: remote.Retryable, Host: c.host, Msg: msg,
			RetryAfter: remote.ParseRetryAfter(r.retryAfter, c.target.Now())}, code, at)
	}
	refusedCertificate := func() error {
		if r.reason != "" && !strings.Contains(r.reason, "PRIVATE KEY") && !strings.Contains(r.reason, c.p.token) {
			at["reason"] = r.reason
		}
		return cause.With(remote.Errorf(remote.Terminal, "%s refused the certificate", c.p.name), c.p.cause(cause.FLYTIMPCertificateRefused), at)
	}
	switch r.code {
	case "PLATFORM_BUSY":
		return wait(c.p.cause(cause.FLYTIMPBusy), c.p.name+" is busy with an update, a restore or a storage operation")
	case "DEPLOYMENT_RUNNING":
		return wait(c.p.cause(cause.FLYTIMPDeploymentRunning), c.p.name+" is installing another certificate")
	case "CERTIFICATE_CHANGED":
		return c.changed("")
	case "DEPLOYMENT_CONFLICT":
		return c.conflict()
	case "HOSTNAME_NOT_SET":
		return c.hostnameNotSet()
	case "HOSTNAME_MISMATCH":
		return c.hostnameMismatch(p.names())
	case "CERTIFICATE_INVALID", "FINGERPRINT_MISMATCH":
		return refusedCertificate()
	}
	return c.failure(r, actionWrite, true)
}

func randomPassword() (vault.Secret, error) {
	raw := make([]byte, 32)
	defer clear(raw)
	if _, err := rand.Read(raw); err != nil {
		return vault.Secret{}, remote.Errorf(remote.Terminal, "could not create the password for the delivery")
	}
	text := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	defer clear(text)
	base64.RawURLEncoding.Encode(text, raw)
	return vault.NewSecret(text), nil
}

// deliveryBody is the request with key, leaf and chain as a PFX file.
func (c *client) deliveryBody(change adapters.Change, req adapters.Request, password vault.Secret) ([]byte, error) {
	key, err := pki.ParsePKCS8(req.Key)
	if err != nil || pki.KeyMatchesCertificate(key, req.Bundle.Leaf) != nil {
		return nil, remote.Errorf(remote.Terminal, "the private key does not match the certificate for %s", c.p.name)
	}
	pfx, err := pki.EncodePFX(key, withRoot(req.Bundle, req.Roots), password)
	if err != nil || len(pfx) > pfxLimit {
		clear(pfx)
		return nil, remote.Errorf(remote.Terminal, "could not build the PFX file for %s", c.p.name)
	}
	defer clear(pfx)
	body, err := json.Marshal(struct {
		DeploymentID        string `json:"deploymentId"`
		ExpectedFingerprint string `json:"expectedFingerprint"`
		Fingerprint         string `json:"fingerprint"`
		PFX                 []byte `json:"pfx"`
		Password            string `json:"password"`
	}{change.OperationID, change.From, change.To, pfx, string(password.Reveal())})
	if err != nil {
		return nil, remote.Errorf(remote.Terminal, "could not encode the %s delivery", c.p.name)
	}
	return body, nil
}

// withRoot adds the issuing root when it signed the leaf itself. FLYTIMP
// otherwise accepts such a leaf only if its server already trusts the root.
func withRoot(b pki.Bundle, roots []*x509.Certificate) pki.Bundle {
	if len(b.Chain) != 0 {
		return b
	}
	for _, root := range roots {
		if b.Leaf.CheckSignatureFrom(root) == nil {
			return pki.Bundle{Leaf: b.Leaf, Chain: []*x509.Certificate{root}}
		}
	}
	return b
}
