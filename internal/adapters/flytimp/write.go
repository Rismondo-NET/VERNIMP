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

const pfxLimit = 1 << 20

// deployment is FLYTIMP's record of one delivery.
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
		return remote.Errorf(remote.Terminal, "the FLYTIMP change does not match the delivery plan")
	}
	c, p, err := console(ctx, t, []adapters.Binding{b})
	if err != nil {
		return err
	}
	if req.Endpoint == nil || *req.Endpoint != c.endpoint {
		return remote.Errorf(remote.Conflict, "the FLYTIMP address changed after planning")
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
	body, err := deliveryBody(change, req, password)
	if err != nil {
		return err
	}
	var d deployment
	refused, err := c.call(ctx, http.MethodPost, deploymentsPath, body, &d)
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
		return cause.With(remote.Errorf(remote.Unknown, "FLYTIMP is still installing the certificate"), cause.FLYTIMPInstalling, map[string]any{"endpoint": c.host})
	case err != nil:
		return remote.New(remote.Unknown, "FLYTIMP did not confirm the delivery", err)
	case outcome.Failure == nil || outcome.Undone:
		return outcome.Failure
	}
	// Nothing says which certificate FLYTIMP uses now, so this is no refusal.
	return remote.New(remote.Unknown, "FLYTIMP could not finish the delivery", outcome.Failure)
}

// UploadOutcome implements adapters.UploadOutcomeAdapter.
func (a *Adapter) UploadOutcome(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (adapters.UploadOutcome, error) {
	var none adapters.UploadOutcome
	if err := a.CheckBinding(b); err != nil {
		return none, err
	}
	if !validUUID(change.OperationID) {
		return none, remote.Errorf(remote.Terminal, "the FLYTIMP deployment ID is missing")
	}
	c, err := connect(t)
	if err != nil {
		return none, err
	}
	var d deployment
	refused, err := c.call(ctx, http.MethodGet, deploymentsPath+"/"+change.OperationID, nil, &d)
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
		return none, remote.Errorf(remote.Retryable, "FLYTIMP answered with another deployment")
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
			remote.Errorf(remote.Terminal, "FLYTIMP put the previous certificate back"), cause.FLYTIMPCertificateRestored, evidence)}, nil
	case stateFailed:
		return adapters.UploadOutcome{Ended: true, Failure: cause.With(
			remote.Errorf(remote.Terminal, "FLYTIMP could not say which certificate it uses"), cause.FLYTIMPCertificateUncertain, evidence)}, nil
	case stateInstalling:
		return none, cause.With(&remote.Error{Kind: remote.Retryable, Host: c.host, Msg: "FLYTIMP is still installing the certificate"},
			cause.FLYTIMPInstalling, evidence)
	}
	return none, remote.Errorf(remote.Retryable, "FLYTIMP reported an unknown deployment state")
}

func (c *client) changed(served string) error {
	return cause.With(remote.Errorf(remote.Conflict, "the FLYTIMP certificate changed after planning"),
		cause.FLYTIMPCertificateChanged, map[string]any{"endpoint": c.host, "servedFingerprint": served})
}

func (c *client) conflict() error {
	return cause.With(remote.Errorf(remote.Conflict, "the FLYTIMP deployment ID belongs to another certificate"),
		cause.FLYTIMPDeploymentConflict, map[string]any{"endpoint": c.host})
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
		if r.reason != "" && !strings.Contains(r.reason, "PRIVATE KEY") && !strings.Contains(r.reason, "pfa_") {
			at["reason"] = r.reason
		}
		return cause.With(remote.Errorf(remote.Terminal, "FLYTIMP refused the certificate"), cause.FLYTIMPCertificateRefused, at)
	}
	switch r.code {
	case "PLATFORM_BUSY":
		return wait(cause.FLYTIMPBusy, "FLYTIMP is busy with an update, a restore or a storage operation")
	case "DEPLOYMENT_RUNNING":
		return wait(cause.FLYTIMPDeploymentRunning, "FLYTIMP is installing another certificate")
	case "CERTIFICATE_CHANGED":
		return c.changed("")
	case "DEPLOYMENT_CONFLICT":
		return c.conflict()
	case "HOSTNAME_NOT_SET":
		return hostnameNotSet(c.host)
	case "HOSTNAME_MISMATCH":
		return hostnameMismatch(c.host, p.hostname)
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
func deliveryBody(change adapters.Change, req adapters.Request, password vault.Secret) ([]byte, error) {
	key, err := pki.ParsePKCS8(req.Key)
	if err != nil || pki.KeyMatchesCertificate(key, req.Bundle.Leaf) != nil {
		return nil, remote.Errorf(remote.Terminal, "the private key does not match the certificate for FLYTIMP")
	}
	pfx, err := pki.EncodePFX(key, withRoot(req.Bundle, req.Roots), password)
	if err != nil || len(pfx) > pfxLimit {
		clear(pfx)
		return nil, remote.Errorf(remote.Terminal, "could not build the PFX file for FLYTIMP")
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
		return nil, remote.Errorf(remote.Terminal, "could not encode the FLYTIMP delivery")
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
