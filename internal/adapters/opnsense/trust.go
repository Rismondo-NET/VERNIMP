package opnsense

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type trustStore struct{ kind string }

var (
	leafStore = trustStore{kind: "cert"}
	caStore   = trustStore{kind: "ca"}
)

type row struct {
	UUID  string `json:"uuid"`
	RefID string `json:"refid"`
	// What the administrator called the row. Each grid has its own column.
	Domain      text `json:"FromDomain"`
	Name        text `json:"name"`
	Description text `json:"description"`
}

// text is a string that is only shown. Another JSON type counts as empty.
type text string

func (t *text) UnmarshalJSON(raw []byte) error {
	var s string
	if json.Unmarshal(raw, &s) == nil && len(s) <= 256 {
		*t = text(s)
	}
	return nil
}

func grid(ctx context.Context, target adapters.Target, path string) ([]row, error) {
	var result struct {
		Rows  []row `json:"rows"`
		Total *int  `json:"total"`
	}
	if err := call(ctx, target, http.MethodGet, path+"?current=1&rowCount=-1", nil, &result); err != nil {
		return nil, err
	}
	if result.Rows == nil || result.Total == nil || *result.Total != len(result.Rows) || len(result.Rows) > 1024 {
		return nil, remote.Errorf(remote.Terminal, "OPNsense did not return a complete, bounded search result")
	}
	return result.Rows, nil
}

type certificate struct {
	adapters.Object
	subject string
}

func (s trustStore) lookup(ctx context.Context, target adapters.Target, ref string) (*certificate, error) {
	if !refPattern.MatchString(ref) {
		return nil, remote.Errorf(remote.Terminal, "OPNsense trust lookup requires an exact refid")
	}
	// The grid can include private fields. Request at most one row and
	// decode only public fields. call clears the raw response buffer.
	var result struct {
		Rows []struct {
			row
			CRT string `json:"crt"`         // stored certificate, base64 encoded
			PEM string `json:"crt_payload"` // public PEM on releases that provide it
		} `json:"rows"`
		Total *int `json:"total"`
	}
	path := "/api/trust/" + s.kind + "/search?current=1&rowCount=1&searchPhrase=" + url.QueryEscape(ref)
	if err := call(ctx, target, http.MethodGet, path, nil, &result); err != nil {
		return nil, err
	}
	if result.Rows == nil || result.Total == nil || *result.Total != len(result.Rows) || len(result.Rows) > 1 {
		return nil, remote.Errorf(remote.Conflict, "OPNsense trust search did not identify one exact refid")
	}
	if len(result.Rows) == 0 {
		return nil, nil
	}
	item := result.Rows[0]
	if item.RefID != ref || !isUUID(item.UUID) {
		return nil, remote.Errorf(remote.Conflict, "OPNsense trust search did not identify one exact refid")
	}
	public := []byte(item.PEM)
	if item.CRT != "" {
		var err error
		public, err = base64.StdEncoding.DecodeString(item.CRT)
		if err != nil {
			return nil, remote.Errorf(remote.Terminal, "OPNsense did not return a readable trust certificate")
		}
	}
	object := adapters.Object{Name: ref, KeyStatus: "not read"}
	if len(public) == 0 {
		return &certificate{Object: object}, nil
	}
	certs, err := pki.ParseCertificatesPEM(public)
	if err != nil || len(certs) != 1 {
		return nil, remote.Errorf(remote.Terminal, "OPNsense did not return one readable trust certificate")
	}
	object.Fingerprint, object.NotAfter, object.DNSNames = pki.Fingerprint(certs[0]), certs[0].NotAfter, certs[0].DNSNames
	return &certificate{Object: object, subject: certs[0].Subject.String()}, nil
}

func missingIntermediates(ctx context.Context, target adapters.Target, r adapters.Request) ([]*x509.Certificate, error) {
	if len(r.Bundle.Chain) == 0 {
		return nil, nil
	}
	var missing []*x509.Certificate
	// Import issuers before their children so that OPNsense can link them.
	for _, cert := range slices.Backward(r.Bundle.Chain) {
		if !cert.IsCA || cert.CheckSignatureFrom(cert) == nil {
			return nil, remote.Errorf(remote.Terminal, "OPNsense permits only intermediates in the delivery chain")
		}
		fp := pki.Fingerprint(cert)
		present, err := caStore.lookup(ctx, target, fp[:13])
		if err != nil {
			return nil, err
		}
		if present == nil {
			missing = append(missing, cert)
		} else if present.Fingerprint != fp {
			return nil, remote.Errorf(remote.Conflict, "OPNsense intermediate refid is already used by another certificate")
		}
	}
	return missing, nil
}

func (*Adapter) ChainPresent(ctx context.Context, target adapters.Target, r adapters.Request) (bool, error) {
	missing, err := missingIntermediates(ctx, target, r)
	return len(missing) == 0 && err == nil, err
}
