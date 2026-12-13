package opnsense

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	addCertificate = "/api/trust/cert/add"
	addCA          = "/api/trust/ca/add"
)

type trustBody struct {
	RefID       string `json:"refid"`
	Description string `json:"descr"`
	Action      string `json:"action"`
	Certificate string `json:"crt_payload"`
	PrivateKey  string `json:"prv_payload,omitempty"`
}

type selectionBody struct{ group, field, ref string }

func (b selectionBody) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]map[string]string{b.group: {b.field: b.ref}})
}

func allowedWrite(path string, body any) bool {
	switch b := body.(type) {
	case map[string]trustBody:
		if len(b) != 1 {
			return false
		}
		if cert, ok := b["cert"]; ok {
			return path == addCertificate && cert.Action == "import" && refPattern.MatchString(cert.RefID) && cert.PrivateKey != ""
		}
		ca, ok := b["ca"]
		if !ok || path != addCA || ca.Action != "existing" || !refPattern.MatchString(ca.RefID) || ca.PrivateKey != "" {
			return false
		}
		certs, err := pki.ParseCertificatesPEM([]byte(ca.Certificate))
		return err == nil && len(certs) == 1 && certs[0].IsCA && certs[0].CheckSignatureFrom(certs[0]) != nil
	case selectionBody:
		return refPattern.MatchString(b.ref) && slices.ContainsFunc(bindingKinds, func(k bindingKind) bool {
			id, ok := strings.CutPrefix(path, k.set+"/")
			return ok && isUUID(id) && b.group == k.group && b.field == k.field
		})
	case nil:
		return slices.ContainsFunc(bindingKinds, func(k bindingKind) bool { return path == k.apply })
	}
	return false
}

func write(ctx context.Context, target adapters.Target, path string, body any) error {
	if !allowedWrite(path, body) {
		return remote.Errorf(remote.Terminal, "OPNsense operation is outside the write allowlist")
	}
	var result struct {
		Result string `json:"result"`
		Status string `json:"status"`
	}
	if err := call(ctx, target, http.MethodPost, path, body, &result); err != nil {
		return err
	}
	if (body != nil && result.Result == "saved") || (body == nil && (result.Result == "ok" || result.Status == "ok")) {
		return nil
	}
	if body != nil && result.Result == "failed" {
		return remote.Errorf(remote.Terminal, "OPNsense refused the certificate or selection")
	}
	return remote.Errorf(remote.Unknown, "OPNsense did not confirm the write")
}

func (*Adapter) Import(ctx context.Context, target adapters.Target, r adapters.Request, name string) error {
	ref, err := intendedRef(r)
	if err != nil {
		return err
	}
	if name != ref {
		return remote.Errorf(remote.Terminal, "OPNsense import refid does not belong to this leaf")
	}
	found, err := leafStore.lookup(ctx, target, ref)
	if err != nil {
		return err
	}
	if found != nil {
		if found.Fingerprint != r.Fingerprint {
			return remote.Errorf(remote.Conflict, "OPNsense trust object changed before import")
		}
		return nil
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "OPNsense import requires the intended leaf's private key")
	}
	return write(ctx, target, addCertificate, map[string]trustBody{"cert": {
		RefID: ref, Description: "vernimp-" + r.Fingerprint, Action: "import",
		Certificate: string(pki.EncodeCertificatesPEM(r.Bundle.Leaf)), PrivateKey: string(r.Key.Reveal()),
	}})
}

func (*Adapter) ImportChain(ctx context.Context, target adapters.Target, r adapters.Request) error {
	missing, err := missingIntermediates(ctx, target, r)
	if err != nil {
		return err
	}
	for _, cert := range missing {
		fp := pki.Fingerprint(cert)
		if err := write(ctx, target, addCA, map[string]trustBody{"ca": {
			RefID: fp[:13], Description: "vernimp-ca-" + fp, Action: "existing", Certificate: string(pki.EncodeCertificatesPEM(cert)),
		}}); err != nil {
			return err
		}
	}
	return nil
}

func (*Adapter) Bind(ctx context.Context, target adapters.Target, b adapters.Binding, c adapters.Change) error {
	k, uuid, err := resolve(b)
	if err != nil {
		return err
	}
	current, err := k.selection(ctx, target, uuid)
	if err != nil || current == c.To {
		return err
	}
	if current != c.From {
		return remote.Errorf(remote.Conflict, "OPNsense binding selection changed since planning")
	}
	if c.To != "" {
		if !refPattern.MatchString(c.To) {
			return remote.Errorf(remote.Terminal, "OPNsense certificate selection is not a refid")
		}
		cert, err := leafStore.lookup(ctx, target, c.To)
		if err != nil {
			return err
		}
		if cert == nil || cert.Fingerprint == "" {
			return remote.Errorf(remote.Conflict, "OPNsense selection requires an existing certificate")
		}
	}
	return write(ctx, target, k.set+"/"+uuid, selectionBody{group: k.group, field: k.field, ref: c.To})
}

func (a *Adapter) Rollback(ctx context.Context, target adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		if change, ok := previous[b.Key()]; ok {
			if err := a.Bind(ctx, target, b, change); err != nil {
				return err
			}
		}
	}
	return nil
}

func (*Adapter) CaptureApply(ctx context.Context, target adapters.Target, b adapters.Binding, change adapters.Change) (json.RawMessage, error) {
	k, uuid, err := resolve(b)
	if err != nil {
		return nil, err
	}
	selected, err := k.selection(ctx, target, uuid)
	if err != nil {
		return nil, err
	}
	if selected != change.To {
		return nil, remote.Errorf(remote.Conflict, "OPNsense selection changed before service apply")
	}
	// The service API gives no certificate-specific runtime revision.
	return nil, nil
}

func (*Adapter) Applied(context.Context, adapters.Target, adapters.Binding, adapters.Change) (bool, error) {
	return false, nil
}

// Apply issues only the reload for the validated binding kind.
func (*Adapter) Apply(ctx context.Context, target adapters.Target, b adapters.Binding, change adapters.Change) error {
	k, _, err := resolve(b)
	if err != nil {
		return err
	}
	if !refPattern.MatchString(change.To) {
		return remote.Errorf(remote.Terminal, "OPNsense apply requires a certificate refid")
	}
	return write(ctx, target, k.apply, nil)
}
