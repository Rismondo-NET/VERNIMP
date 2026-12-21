package authz

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// IssuingCAAnchors lists the SPKI fingerprints explicitly trusted per
// environment. Lab and staging list roots. Production lists the anchors an
// operator explicitly trusts for existing manual production uploads; it never
// turns an unknown root into a trusted one, and an unknown root still carries
// production safeguards.
type IssuingCAAnchors struct {
	Lab        []string `json:"lab,omitempty"`
	Staging    []string `json:"staging,omitempty"`
	Production []string `json:"production,omitempty"`
}

func (a IssuingCAAnchors) fingerprints() (map[string]string, error) {
	out := map[string]string{}
	for env, list := range map[string][]string{store.EnvLab: a.Lab, store.EnvStaging: a.Staging, store.EnvProduction: a.Production} {
		for _, raw := range list {
			fp := strings.ToLower(raw)
			if decoded, err := hex.DecodeString(fp); err != nil || len(decoded) != 32 {
				return nil, errors.New("issuing CA trust anchors must be SHA-256 SPKI fingerprints in hex")
			}
			if previous := out[fp]; previous != "" && previous != env {
				return nil, errors.New("an issuing CA trust anchor can belong to one environment only")
			}
			out[fp] = env
		}
	}
	return out, nil
}

// IssuingCAEnvironment derives the environment from all roots retained by a
// subordinate profile. Unknown or mixed trust carries production safeguards.
func (p Environments) IssuingCAEnvironment(ctx context.Context, q store.Querier, rootsPEM string) (string, error) {
	if rootsPEM == "" {
		return store.EnvProduction, nil
	}
	roots, err := pki.ParseCertificatesPEM([]byte(rootsPEM))
	if err != nil {
		return "", err
	}
	known, err := p.IssuingCAAnchors.fingerprints()
	if err != nil {
		return "", err
	}
	local, err := store.IssuingLocalRootAnchors(ctx, q)
	if err != nil {
		return "", err
	}
	for _, root := range local {
		cert, err := x509.ParseCertificate(root.DER)
		if err != nil {
			return "", err
		}
		fp := pki.SPKIFingerprint(cert)
		if previous := known[fp]; previous != "" && previous != root.Environment {
			known[fp] = store.EnvProduction
		} else {
			known[fp] = root.Environment
		}
	}
	env := known[pki.SPKIFingerprint(roots[0])]
	for _, root := range roots {
		if env == "" || known[pki.SPKIFingerprint(root)] != env {
			return store.EnvProduction, nil
		}
	}
	return env, nil
}

// CheckCAProfile rechecks the trust boundary before issuance or delivery.
func (p Environments) CheckCAProfile(ctx context.Context, q store.Querier, ca store.CAProfile) error {
	if ca.Source == store.CASourceManual {
		return nil // manual trust is evaluated against each signed version
	}
	if ca.Source == "" || ca.Source == store.CASourceACME {
		return p.CheckStaging(ca.Environment, ca.DirectoryURL)
	}
	if ca.Source == store.CASourceVernimp {
		kind, err := store.IssuingCAKind(ctx, q, ca.ID)
		if err != nil {
			return err
		}
		if kind == store.IssuingRoot {
			return nil
		}
	}
	env, err := p.IssuingCAEnvironment(ctx, q, ca.IssuerRootsPEM)
	if err != nil {
		return err
	}
	if env != ca.Environment && ca.Environment != store.EnvProduction {
		if ca.Source == store.CASourceVernimp {
			return fmt.Errorf("%w: the subordinate CA trust anchors now require the %s environment; review the configured anchors", ErrEnvironment, env)
		}
		return fmt.Errorf("%w: the CA profile's trust anchors require the %s environment; review the configured anchors", ErrEnvironment, env)
	}
	return nil
}
