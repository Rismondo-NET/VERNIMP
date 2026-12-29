package awssecrets

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	current  = "AWSCURRENT"
	previous = "AWSPREVIOUS"
	staged   = "VERNIMP"
	maxValue = 65536
)

var versionPattern = regexp.MustCompile(`^vernimp-[0-9a-f]{56}$`)

// Wipe the owned buffers. JSON strings, TLS and parsed keys can retain copies.
type wireSecret struct{ vault.Secret }

func (s wireSecret) MarshalJSON() ([]byte, error) { return json.Marshal(string(s.Reveal())) }
func (s *wireSecret) UnmarshalJSON(data []byte) error {
	if s.Reveal() != nil {
		s.Zero()
		return errors.New("duplicate secret field")
	}
	var v string
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	s.Secret = vault.SecretString(v)
	return nil
}

type document struct {
	Leaf  string     `json:"tls.crt"`
	Chain string     `json:"ca.crt"`
	Key   wireSecret `json:"tls.key"`
}
type certificate struct {
	id, fingerprint string
	leaf            *x509.Certificate
	chain           []*x509.Certificate
}

func (c certificate) selection() []string {
	if c.id == "" {
		return nil
	}
	return []string{c.fingerprint, c.id}
}
func foreign() error { return problem(remote.Conflict, cause.SecretsForeign) }
func changed() error { return problem(remote.Conflict, cause.SecretsChanged) }

func encode(bundle pki.Bundle, key vault.Secret) []byte {
	data, _ := json.Marshal(document{string(pki.EncodeCertificatesPEM(bundle.Leaf)), string(pki.EncodeCertificatesPEM(bundle.Chain...)), wireSecret{key}})
	return data
}

func parse(value vault.Secret) (certificate, error) {
	var d document
	defer func() { d.Key.Zero() }()
	if value.Len() > maxValue || json.Unmarshal(value.Reveal(), &d) != nil {
		return certificate{}, foreign()
	}
	bundle, err := pki.ParseBundle([]byte(d.Leaf + d.Chain))
	if err != nil {
		return certificate{}, foreign()
	}
	key, err := pki.ParsePKCS8(d.Key.Secret)
	if err != nil {
		return certificate{}, foreign()
	}
	if pki.KeyMatchesCertificate(key, bundle.Leaf) != nil {
		return certificate{}, problem(remote.Conflict, cause.SecretsMismatch)
	}
	// A byte comparison also rejects duplicate or case folded JSON names, extra
	// PEM blocks and trailing text that permissive decoders would discard.
	canonical, err := pki.MarshalPKCS8(key)
	if err != nil {
		return certificate{}, foreign()
	}
	defer canonical.Zero()
	data := encode(bundle, canonical)
	defer clear(data)
	if !bytes.Equal(data, value.Reveal()) {
		return certificate{}, foreign()
	}
	return certificate{leaf: bundle.Leaf, chain: bundle.Chain, fingerprint: pki.Fingerprint(bundle.Leaf)}, nil
}

type labels struct{ current, previous, staged string }

func (a *Adapter) labels(ctx context.Context, t adapters.Target, b adapters.Binding) (labels, error) {
	if err := a.CheckTargetBinding(ctx, t, b); err != nil {
		return labels{}, err
	}
	arn := b.Params[ParamARN]
	var out struct {
		ARN                string
		DeletedDate        *json.Number
		VersionIdsToStages map[string][]string
	}
	if err := a.call(ctx, t, describe{arn}, &out); err != nil {
		return labels{}, err
	}
	if out.ARN != arn {
		return labels{}, changed()
	}
	if out.DeletedDate != nil {
		return labels{}, problem(remote.Conflict, cause.SecretsMissing)
	}
	var l labels
	for id, stages := range out.VersionIdsToStages {
		for _, s := range stages {
			var field *string
			switch s {
			case current:
				field = &l.current
			case previous:
				field = &l.previous
			case staged:
				field = &l.staged
			default:
				continue
			}
			if *field != "" || id == "" {
				return labels{}, changed()
			}
			*field = id
		}
	}
	if l.current == "" && len(out.VersionIdsToStages) != 0 {
		return labels{}, changed()
	}
	return l, nil
}

func (a *Adapter) version(ctx context.Context, t adapters.Target, arn, id, stage string) (certificate, error) {
	var out struct {
		ARN, VersionId string
		VersionStages  []string
		SecretString   wireSecret
		SecretBinary   json.RawMessage
	}
	defer func() { out.SecretString.Zero(); clear(out.SecretBinary) }()
	requested := stage
	// Read by ID alone because a replay can have lost its staging label.
	if stage == staged {
		requested = ""
	}
	if err := a.call(ctx, t, get{arn, id, requested}, &out); err != nil {
		if cause.Of(err).Code == cause.SecretsMissing {
			if stage == previous {
				return certificate{}, problem(remote.Conflict, cause.SecretsPrevious)
			}
			// Describe or Put just identified this version. Get can lag
			// behind it. Preserve the operation until the next observation.
			return certificate{}, unanswered(false)
		}
		return certificate{}, err
	}
	if out.ARN != arn || out.VersionId != id {
		return certificate{}, changed()
	}
	if !slices.Contains(out.VersionStages, stage) {
		if stage == staged {
			return certificate{}, errDisplaced
		}
		return certificate{}, changed()
	}
	if len(out.SecretBinary) != 0 || !versionPattern.MatchString(id) {
		return certificate{}, foreign()
	}
	c, err := parse(out.SecretString.Secret)
	c.id = id
	return c, err
}

func (a *Adapter) selected(ctx context.Context, t adapters.Target, b adapters.Binding) (certificate, error) {
	l, err := a.labels(ctx, t, b)
	if err != nil || l.current == "" {
		return certificate{}, err
	}
	return a.version(ctx, t, b.Params[ParamARN], l.current, current)
}

var errDisplaced = errors.New("staging label absent")

const stagedReadDelay = 200 * time.Millisecond

// A repeat of Put with the same token does not restore a moved label.
// Confirm displacement with both views before ending the operation. The version
// that was current before the write still carries the label from its own
// delivery. Seeing the label there means that both reads are older than the write.
func (a *Adapter) stagedVersion(ctx context.Context, t adapters.Target, b adapters.Binding, id, before string) (certificate, error) {
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return certificate{}, unanswered(true)
			case <-time.After(stagedReadDelay):
			}
		}
		v, err := a.version(ctx, t, b.Params[ParamARN], id, staged)
		if !errors.Is(err, errDisplaced) {
			return v, err
		}
		l, err := a.labels(ctx, t, b)
		if err != nil {
			return certificate{}, err
		}
		if l.staged != "" && l.staged != id && l.staged != before {
			return certificate{}, changed()
		}
	}
	return certificate{}, unanswered(true)
}
