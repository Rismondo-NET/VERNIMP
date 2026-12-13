package entra

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// This file is the entire Graph write surface. An exact application UUID and
// this closed body shape are the only PATCH allowed. The PFX is a Graph Binary
// (JSON base64), and the password is an independent random value per attempt.
const pfxCredentialType = "X509CertAndPassword"

type certificatePatch struct {
	Publishing struct {
		Key struct {
			Type  string `json:"type"`
			Value []byte `json:"value"`
		} `json:"verifiedCustomDomainKeyCredential"`
		Password struct {
			Value string `json:"value"`
		} `json:"verifiedCustomDomainPasswordCredential"`
	} `json:"onPremisesPublishing"`
}

func customDomainPatch(pfx []byte, password string) certificatePatch {
	var patch certificatePatch
	patch.Publishing.Key.Type, patch.Publishing.Key.Value = pfxCredentialType, pfx
	patch.Publishing.Password.Value = password
	return patch
}

func allowedWrite(method, path string) bool {
	id, ok := strings.CutPrefix(path, applications+"/")
	return method == http.MethodPatch && ok && isID(id)
}

// Upload is the combined import/selection step. The caller journals it and
// reconciles by ReadBack; we also check the previous selection at the point of
// use. A foreign change or a moved external name never authorizes a new write.
func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change, r adapters.Request) error {
	if err := a.CheckBinding(b); err != nil {
		return err
	}
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	if c.To != name {
		return unsupported()
	}
	id := b.Params[ParamApplication]
	p, err := a.publishing(ctx, t, id)
	if err != nil {
		return err
	}
	ep := p.endpoint()
	if r.Endpoint == nil || *r.Endpoint != ep || defaultDomain(ep.Host) || r.Bundle.Leaf.VerifyHostname(ep.Host) != nil {
		return problem(remote.Conflict, "application_endpoint_changed", "The external HTTPS name is not the planned custom domain covered by the certificate; nothing is uploaded.", map[string]any{"binding": b.Key()})
	}
	previous := ""
	if p.Metadata != nil {
		previous = p.Metadata.Thumbprint
	}
	if previous == name {
		return nil
	}
	if previous != c.From {
		return problem(remote.Conflict, "application_certificate_changed", "Graph reports a different certificate than the plan recorded; nothing is uploaded.", map[string]any{"binding": b.Key(), "thumbprintAlgorithm": "SHA-1", "observedThumbprint": previous})
	}
	token, err := a.token(ctx, t)
	if err != nil {
		return err
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return problem(remote.Terminal, "application_certificate_key_unavailable", "The version's matching private key is not available; nothing is uploaded.", nil)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return problem(remote.Retryable, "application_pfx_unavailable", "A password for this upload could not be generated.", nil)
	}
	password := base64.RawURLEncoding.EncodeToString(nonce[:])
	clear(nonce[:])
	pfx, err := pki.EncodePFX(key, r.Bundle, vault.SecretString(password))
	if err != nil {
		return problem(remote.Terminal, "application_pfx_unavailable", "The version could not be exported as a PFX; nothing is uploaded.", nil)
	}
	defer clear(pfx)
	err = call(ctx, t, graphHost, http.MethodPatch, applications+"/"+id, nil, customDomainPatch(pfx, password), token.value, nil)
	a.forgetRejectedBearer(t, token, err)
	return err
}
