package fortios

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// This file is the only code that changes a FortiGate. What may be written is
// the data below: two import endpoints and a table of binding kinds, each naming
// one CMDB table and one field of it. A further binding kind is a further row.
// There is no delete operation of any kind.

// The binding kinds. docs/FORTIOS.md records where each was observed.
const (
	KindAdminServerCert = "system.global/admin-server-cert"
	KindAuthCert        = "user.setting/auth-cert"
	KindSAMLCert        = "user.saml/cert"
	KindInspectionCert  = "firewall.ssl-ssh-profile/server-cert"
)

// ParamEntry names the entry of a CMDB table a binding addresses.
const ParamEntry = "entry"

type shape int

const (
	stringValue shape = iota // the field holds one object name
	nameList                 // the field holds [{"name": ...}, ...]
)

type bindingKind struct {
	kind        string
	description string
	table       string // CMDB path of the object or table
	field       string // the one field that may be written
	shape       shape
	// usageAttribute is how object/usage names the field that references a
	// certificate, when that differs from field: the SAML entry reports "name",
	// not "cert" (observed, docs/FORTIOS.md).
	usageAttribute string
	// entry: the table has entries and the binding names one of them.
	entry            bool
	controlChannel   bool
	endpointOptional bool
	readBackOnly     bool
}

// Reading these fields was observed on FortiOS 8.0.3 (docs/FORTIOS.md), at
// cmdb/<path>/<name>[/<entry>] with the entry name URL-escaped: cmdb/user/setting,
// cmdb/user/saml/<entry>, cmdb/firewall/ssl-ssh-profile/<entry>. The dotted form
// (cmdb/user.setting) answers 405 on the device. system/global was observed as
// cmdb/system/global.
//
// UNVERIFIED: writing them with PUT on the same path, and for a table entry on
// <table>/<url-escaped entry name>, with a body holding only the one field. No
// write has been made to a device.
var bindingKinds = []bindingKind{
	{
		kind:           KindAdminServerCert,
		description:    "Certificate of the administrative HTTPS listener (system global, admin-server-cert)",
		table:          "/api/v2/cmdb/system/global",
		field:          "admin-server-cert",
		controlChannel: true,
	},
	{
		kind:        KindAuthCert,
		description: "Certificate of the authentication portal and the IKE SAML port (user setting, auth-cert)",
		table:       "/api/v2/cmdb/user/setting",
		field:       "auth-cert",
		// Fortinet documents auth-cert as the certificate of auth-ike-saml-port
		// (FortiOS 7.2 to 8.0.3), so with dial-up IPsec SAML that port is this
		// binding's endpoint. Observed 2026-12-10: the portal itself (port 1003)
		// is offered only on a captive-portal interface the management network
		// cannot reach, so without IPsec SAML a binding names no endpoint and
		// ends at "bound".
		endpointOptional: true,
	},
	{
		kind:        KindSAMLCert,
		description: "SAML service-provider signing certificate (user saml, cert)",
		table:       "/api/v2/cmdb/user/saml",
		field:       "cert",
		entry:       true,
		// Observed: the SAML entry is reported with attribute "name".
		usageAttribute: "name",
		// The SP certificate signs SAML messages and is not served on any TLS
		// listener (the SAML port presents user setting auth-cert), so no probe
		// can verify it: the binding ends at "bound".
		readBackOnly: true,
	},
	{
		kind:             KindInspectionCert,
		description:      "Server certificate of one SSL/SSH inspection profile (firewall ssl-ssh-profile, server-cert)",
		table:            "/api/v2/cmdb/firewall/ssl-ssh-profile",
		field:            "server-cert",
		shape:            nameList,
		entry:            true,
		endpointOptional: true,
	},
}

const (
	importPath   = "/api/v2/monitor/vpn-certificate/local/import"
	caImportPath = "/api/v2/monitor/vpn-certificate/ca/import"
	// errAlreadyPresent is the device error of a CA certificate that exists.
	//
	// UNVERIFIED: taken from the acme.sh deploy hook, as is the shape of the
	// error response ({"status":"error","error":-328}).
	errAlreadyPresent = -328
)

// importBody lists exactly the fields the import may send.
//
// UNVERIFIED: the request is taken from the acme.sh deploy hook, not from this
// version: type "regular", scope "global", certname, file_content (base64 of the
// PEM chain), key_file_content (base64 of the PEM key), no password. Which key
// encodings the device accepts (unencrypted PKCS#8, RSA, ECDSA) is unknown.
type importBody struct {
	Type           string `json:"type"`
	CertName       string `json:"certname"`
	FileContent    string `json:"file_content"`
	KeyFileContent string `json:"key_file_content"`
	Scope          string `json:"scope"`
}

// caImportBody lists exactly the fields the CA import may send.
//
// UNVERIFIED: taken from the acme.sh deploy hook. The name the device gives the
// imported certificate is unknown, and nothing here depends on it.
type caImportBody struct {
	ImportMethod string `json:"import_method"`
	FileContent  string `json:"file_content"`
	Scope        string `json:"scope"`
}

// nameRef is one element of a list-valued CMDB field.
type nameRef struct {
	Name string `json:"name"`
}

func findKind(kind string) (bindingKind, bool) {
	i := slices.IndexFunc(bindingKinds, func(k bindingKind) bool { return k.kind == kind })
	if i < 0 {
		return bindingKind{}, false
	}
	return bindingKinds[i], true
}

// validEntry accepts the entry names a binding may carry. Names may contain
// spaces; nothing that could change the meaning of a path is accepted.
func validEntry(name string) bool {
	if name == "" || len(name) > 63 || strings.TrimSpace(name) != name || name[0] == '.' {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return false
		}
		return !strings.ContainsRune(" ._@()+-", r)
	})
}

// usage is the attribute object/usage reports for a reference of this kind.
func (k bindingKind) usage() string {
	if k.usageAttribute != "" {
		return k.usageAttribute
	}
	return k.field
}

// path is the CMDB path of the one object a binding of this kind addresses.
func (k bindingKind) path(entry string) string {
	if !k.entry {
		return k.table
	}
	return k.table + "/" + url.PathEscape(entry)
}

// resolve finds the row of a binding and checks its parameters.
func resolve(b adapters.Binding) (bindingKind, string, error) {
	k, ok := findKind(b.Kind)
	if !ok {
		return k, "", remote.Errorf(remote.Terminal, "fortios: unknown binding kind %q", b.Kind)
	}
	if !k.entry {
		if len(b.Params) != 0 {
			return k, "", remote.Errorf(remote.Terminal, "fortios: %s takes no parameters", k.kind)
		}
		return k, "", nil
	}
	entry := b.Params[ParamEntry]
	if len(b.Params) != 1 || !validEntry(entry) {
		return k, "", remote.Errorf(remote.Terminal,
			"fortios: %s needs the parameter %q: an entry name of letters, digits, spaces and ._@()+-", k.kind, ParamEntry)
	}
	return k, entry, nil
}

// CheckBinding implements adapters.Adapter.
func (a *Adapter) CheckBinding(b adapters.Binding) error {
	_, _, err := resolve(b)
	return err
}

// allowedWrite is checked by write before anything is sent.
func allowedWrite(method, path string, body any) bool {
	if method == http.MethodDelete {
		name, ok := strings.CutPrefix(path, localPath+"/")
		return ok && objectName.MatchString(name) && body == nil
	}
	switch b := body.(type) {
	case importBody:
		return method == http.MethodPost && path == importPath && b.Type == "regular" && b.Scope == "global" && objectName.MatchString(b.CertName)
	case caImportBody:
		if method != http.MethodPost || path != caImportPath || b.ImportMethod != "file" || b.Scope != "global" {
			return false
		}
		data, err := base64.StdEncoding.DecodeString(b.FileContent)
		if err != nil {
			return false
		}
		certs, err := pki.ParseCertificatesPEM(data)
		return err == nil && len(certs) == 1 && certs[0].IsCA && !bytes.Equal(certs[0].RawIssuer, certs[0].RawSubject)
	case map[string]any:
		if method != http.MethodPut || len(b) != 1 {
			return false
		}
		return slices.ContainsFunc(bindingKinds, func(k bindingKind) bool {
			value, has := b[k.field]
			if !has {
				return false
			}
			if k.entry {
				escaped, ok := strings.CutPrefix(path, k.table+"/")
				if !ok {
					return false
				}
				entry, err := url.PathUnescape(escaped)
				if err != nil || !validEntry(entry) || k.path(entry) != path {
					return false
				}
			} else if path != k.table {
				return false
			}
			switch v := value.(type) {
			case string:
				return k.shape == stringValue
			case []nameRef:
				return k.shape == nameList && len(v) > 0 && !slices.ContainsFunc(v, func(r nameRef) bool { return r.Name == "" })
			}
			return false
		})
	}
	return false
}

func write(ctx context.Context, t adapters.Target, method, path string, body any, what string) error {
	if !allowedWrite(method, path, body) {
		return remote.Errorf(remote.Terminal, "fortios: %s %s is not on the write allowlist", method, path)
	}
	return call(ctx, t, method, path, url.Values{}, body, nil, what)
}

// Import creates the certificate object with the full chain.
func (a *Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, name string) error {
	_, err := a.ImportWithOrigin(ctx, t, r, name)
	return err
}

// ImportWithOrigin reports creation only on an acknowledged import. Reusing an
// identical object, even one whose name has our prefix, grants no ownership.
func (a *Adapter) ImportWithOrigin(ctx context.Context, t adapters.Target, r adapters.Request, name string) (adapters.ImportOrigin, error) {
	if name != ObjectName(r.Fingerprint) {
		return "", remote.Errorf(remote.Terminal, "fortios: object name does not belong to this certificate")
	}
	existing, found, err := a.object(ctx, t, name)
	if err != nil {
		return "", err
	}
	if found {
		return "", sameCertificate(existing, r.Fingerprint)
	}
	if r.Key.IsZero() {
		return "", remote.Errorf(remote.Terminal, "fortios: import needs the private key")
	}
	err = write(ctx, t, http.MethodPost, importPath, importBody{
		Type:           "regular",
		CertName:       name,
		FileContent:    b64(r.Bundle.PEM()),
		KeyFileContent: b64(r.Key.Reveal()),
		Scope:          "global",
	}, "import certificate")
	if err != nil {
		return "", err
	}
	return adapters.CreatedObject, nil
}

// ImportChain implements adapters.Adapter: each intermediate the device does not
// report is imported as a CA certificate.
func (a *Adapter) ImportChain(ctx context.Context, t adapters.Target, r adapters.Request) error {
	missing, err := a.missingIntermediates(ctx, t, r)
	if err != nil {
		return err
	}
	for _, c := range missing {
		err := write(ctx, t, http.MethodPost, caImportPath, caImportBody{
			ImportMethod: "file",
			FileContent:  b64(pki.EncodeCertificatesPEM(c)),
			Scope:        "global",
		}, "import CA certificate")
		var device *deviceError
		if errors.As(err, &device) && device.code == errAlreadyPresent {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Bind sets the one allowlisted field of the binding. In a list only the element
// naming c.From is replaced.
func (a *Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	k, entry, err := resolve(b)
	if err != nil {
		return err
	}
	var value any = c.To
	if k.shape == nameList {
		current, err := a.read(ctx, t, k, entry)
		if err != nil {
			return err
		}
		if slices.Contains(current, c.To) {
			return nil
		}
		if c.To == "" || !slices.Contains(current, c.From) {
			return remote.Errorf(remote.Conflict, "fortios: %s does not name %q; the list is left as it is", b.Key(), c.From)
		}
		list := make([]nameRef, len(current))
		for i, name := range current {
			if name == c.From {
				name = c.To
			}
			list[i] = nameRef{Name: name}
		}
		value = list
	}
	return write(ctx, t, http.MethodPut, k.path(entry), map[string]any{k.field: value}, "change "+k.field)
}

// Rollback restores previous selections. It selects existing objects only;
// nothing is imported or removed.
func (a *Adapter) Rollback(ctx context.Context, t adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		change, ok := previous[b.Key()]
		if !ok {
			continue
		}
		if err := a.Bind(ctx, t, b, change); err != nil {
			return err
		}
	}
	return nil
}
