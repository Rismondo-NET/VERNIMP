package azurekeyvault

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type certificateDocument struct {
	ID         string `json:"id"`
	Thumbprint string `json:"x5t"`
	DER        []byte `json:"cer"`
	Attributes struct {
		Enabled *bool `json:"enabled"`
		Expires int64 `json:"exp"`
	} `json:"attributes"`
}

type certificate struct {
	id, fingerprint, thumbprint string
	notAfter                    time.Time
}

func (doc certificateDocument) certificate(t adapters.Target, name string) (certificate, error) {
	said, version, err := splitCertificateID(t, doc.ID)
	if err != nil || said != name || version == "" || doc.Attributes.Enabled == nil || doc.Attributes.Expires <= 0 {
		return certificate{}, shape()
	}
	leaf, err := x509.ParseCertificate(doc.DER)
	thumbprint, thumbErr := base64.RawURLEncoding.DecodeString(doc.Thumbprint)
	sum := sha1.Sum(doc.DER) // The API's x5t is SHA-1. Local identity remains SHA-256.
	if err != nil || thumbErr != nil || !bytes.Equal(thumbprint, sum[:]) || doc.Attributes.Expires != leaf.NotAfter.Unix() {
		return certificate{}, shape()
	}
	if !*doc.Attributes.Enabled {
		return certificate{}, problem(remote.Conflict, "keyvault_version_disabled", "Key Vault marks the latest certificate version disabled. Check the version and its consumers before retrying.")
	}
	return certificate{id: doc.ID, fingerprint: pki.Fingerprint(leaf), thumbprint: hex.EncodeToString(sum[:]), notAfter: leaf.NotAfter}, nil
}

func splitCertificateID(t adapters.Target, raw string) (name, version string, err error) {
	id, err := url.Parse(raw)
	if err != nil || !sameVault(t, id) || id.RawQuery != "" || id.ForceQuery {
		return "", "", shape()
	}
	path, ok := strings.CutPrefix(id.Path, certificates+"/")
	if !ok {
		return "", "", shape()
	}
	name, version, versioned := strings.Cut(path, "/")
	name = strings.ToLower(name)
	if !certName.MatchString(name) || (versioned && !versionID.MatchString(version)) {
		return "", "", shape()
	}
	return name, version, nil
}

func sameVault(t adapters.Target, u *url.URL) bool {
	return u.Scheme == "https" && strings.EqualFold(u.Hostname(), t.Config[vaultField]+vaultSuffix) &&
		(u.Port() == "" || u.Port() == "443") && u.User == nil && u.Fragment == "" && u.Opaque == "" && u.RawPath == ""
}

func versionQuery() url.Values { return url.Values{"api-version": {apiVersion}} }

func (a *Adapter) selected(ctx context.Context, t adapters.Target, b adapters.Binding) (certificate, error) {
	if err := a.CheckBinding(b); err != nil {
		return certificate{}, remote.New(remote.Terminal, "invalid Key Vault binding", err)
	}
	name := b.Params[ParamName]
	var doc certificateDocument
	err := a.vaultRequest(ctx, t, http.MethodGet, certificates+"/"+name, versionQuery(), nil, &doc)
	if why := cause.Of(err); why.Code == "keyvault_certificate_missing" {
		return certificate{}, nil
	}
	if err != nil {
		return certificate{}, err
	}
	return doc.certificate(t, name)
}

type certificatePage struct {
	Items []certificateDocument `json:"value"`
	Next  string                `json:"nextLink"`
}

func (a *Adapter) page(ctx context.Context, t adapters.Target, q url.Values) (certificatePage, error) {
	var page certificatePage
	if err := a.vaultRequest(ctx, t, http.MethodGet, certificates, q, nil, &page); err != nil {
		return page, err
	}
	if page.Items == nil {
		return page, shape()
	}
	return page, nil
}

func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	q := versionQuery()
	q.Set("maxresults", "1")
	if _, err := a.page(ctx, t, q); err != nil {
		return "", err
	}
	return t.Config[vaultField] + vaultSuffix, nil
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	out := adapters.Inventory{Bindings: map[string][]string{}}
	q := versionQuery()
	q.Set("maxresults", "25")
	seen := map[string]bool{}
	for range 40 {
		page, err := a.page(ctx, t, q)
		if err != nil {
			return out, err
		}
		for _, doc := range page.Items {
			name, _, err := splitCertificateID(t, doc.ID)
			if err != nil || seen[name] {
				return out, shape()
			}
			seen[name] = true
			b := adapters.Binding{Kind: Kind, Params: map[string]string{ParamName: name}}
			item := adapters.InventoryPlace{Binding: b.Key(), Name: name, Managed: true}
			if doc.Attributes.Expires > 0 {
				item.NotAfter = time.Unix(doc.Attributes.Expires, 0).UTC()
			}
			if data, err := base64.RawURLEncoding.DecodeString(doc.Thumbprint); err == nil && len(data) == sha1.Size {
				item.Thumbprint = hex.EncodeToString(data)
			}
			out.Places = append(out.Places, item)
		}
		if page.Next == "" {
			return out, nil
		}
		u, err := url.Parse(page.Next)
		if err != nil || !sameVault(t, u) || u.Path != certificates {
			return out, shape()
		}
		next, err := url.ParseQuery(u.RawQuery)
		if err != nil || next.Get("$skiptoken") == "" || next.Get("$skiptoken") == q.Get("$skiptoken") ||
			!allowed(t, t.Config[vaultField]+vaultSuffix, http.MethodGet, certificates, next) {
			return out, shape()
		}
		q = next
	}
	return out, problem(remote.Terminal, "keyvault_response_invalid", "The Key Vault certificate list exceeded its pagination limit.")
}
