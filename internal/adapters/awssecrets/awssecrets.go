// Package awssecrets delivers a PEM certificate and key to an existing AWS secret.
package awssecrets

import (
	"context"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	Type         = "aws-secrets-manager"
	Kind         = "certificate"
	ParamARN     = "secret_arn"
	regionField  = "region"
	accountField = "account_id"
	domain       = ".amazonaws.com"
)

var (
	regionPattern  = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]?$`)
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	arnPattern     = regexp.MustCompile(`^arn:aws:secretsmanager:([a-z0-9-]+):([0-9]{12}):secret:[A-Za-z0-9/_+=.@-]{1,512}-[A-Za-z0-9]{6}$`)
)

type Adapter struct{}

var _ adapters.UploadOutcomeAdapter = (*Adapter)(nil)

func New() *Adapter { return &Adapter{} }

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Type: Type, DisplayName: "AWS Secrets Manager",
		Setup: []string{
			"Create a dedicated secret without a value. Copy its full ARN, including the last six characters.",
			"Allow DescribeSecret, GetSecretValue, PutSecretValue and UpdateSecretVersionStage on that secret.",
			"VERNIMP checks the stored certificate and key. Add a public endpoint to check what the service presents.",
		},
		SignIn:       &adapters.SignIn{Credential: "Access key", Format: `{"access_key_id": "…", "secret_access_key": "…"}`},
		BindingKinds: []adapters.BindingKind{{Kind: Kind, Description: "Secret ARN", Params: []string{ParamARN}, EndpointOptional: true, PublicEndpoint: true}},
		ConfigSchema: []adapters.Field{
			{Name: regionField, Type: "string", Required: true, Description: "AWS region", Hint: "Commercial regions only.", Placeholder: "eu-central-1"},
			{Name: accountField, Type: "string", Required: true, Description: "AWS account ID"},
		},
		Capabilities: adapters.Capabilities{ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true,
			VerificationPropagationDelay: time.Hour, LossyRollbackNotice: "VERNIMP cannot undo the first value or restore a version whose certificate and key it no longer holds."},
		Connection: &adapters.Connection{Environment: "production", CredentialKind: adapters.SuppliedSecret, OutboundHosts: []string{},
			RejectedCredentialCause: cause.SecretsAuthentication,
			OutboundHostTemplates:   []adapters.HostTemplate{{Prefix: "secretsmanager.", ConfigKey: regionField, Suffix: domain}, {Prefix: "sts.", ConfigKey: regionField, Suffix: domain}}},
	}
}

func (*Adapter) CheckConnection(config map[string]string) (map[string]string, error) {
	region, account := strings.TrimSpace(config[regionField]), strings.TrimSpace(config[accountField])
	if len(config) != 2 || !accountPattern.MatchString(account) || !regionPattern.MatchString(region) ||
		strings.HasPrefix(region, "cn-") || strings.HasPrefix(region, "us-gov-") || strings.Contains(region, "-iso") {
		return nil, errors.New("enter only a commercial AWS region and a 12 digit account ID")
	}
	return map[string]string{regionField: region, accountField: account}, nil
}

func (*Adapter) CheckConnectionSecret(_ map[string]string, s vault.Secret) error {
	c, err := credentials(s)
	c.AccessKeyID.Zero()
	c.SecretAccessKey.Zero()
	c.SessionToken.Zero()
	return err
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != Kind || len(b.Params) != 1 || !arnPattern.MatchString(b.Params[ParamARN]) {
		return errors.New("enter the full ARN of one existing AWS secret, including its six character suffix")
	}
	return nil
}

func (a *Adapter) CheckTargetBinding(_ context.Context, t adapters.Target, b adapters.Binding) error {
	m := arnPattern.FindStringSubmatch(b.Params[ParamARN])
	if a.CheckBinding(b) != nil || m[1] != t.Config[regionField] || m[2] != t.Config[accountField] {
		return problem(remote.Conflict, cause.SecretsScope)
	}
	return nil
}

// No ListSecrets permission. The binding supplies the exact ARN.
func (*Adapter) Inventory(context.Context, adapters.Target) (adapters.Inventory, error) {
	return adapters.Inventory{Bindings: map[string][]string{}}, nil
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || r.Fingerprint != pki.Fingerprint(r.Bundle.Leaf) {
		return "", remote.Errorf(remote.Terminal, "the version's public certificate could not be identified")
	}
	return r.Fingerprint, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	fp, err := a.Stage(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	out := adapters.Plan{ObjectName: fp, ObjectExists: len(bindings) > 0}
	for _, b := range bindings {
		c, err := a.selected(ctx, t, b)
		if err != nil {
			return adapters.Plan{}, err
		}
		p := adapters.Place{Key: b.Key()}
		if c.fingerprint != "" {
			p.Current = c.selection()
			p.Replaces, p.ReplacesFingerprint, p.ReplacesNotAfter = c.fingerprint, c.fingerprint, c.leaf.NotAfter
		}
		if c.fingerprint != fp {
			out.ObjectExists = false
			out.Changes = append(out.Changes, "Store a new version of "+b.Params[ParamARN]+".")
		} else if missing := adapters.MissingIntermediates(r.Bundle, c.chain); len(missing) != 0 {
			out.Changes = append(out.Changes, adapters.ChainRepairNote(missing))
		}
		out.Places = append(out.Places, p)
	}
	return out, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, object string, bindings []adapters.Binding) (adapters.State, error) {
	out := adapters.State{ObjectExists: object != "" && len(bindings) > 0, Bindings: map[string][]string{}, Fingerprints: map[string]string{},
		StoredChains: map[string][]*x509.Certificate{}, Leaves: map[string]*x509.Certificate{}}
	for _, b := range bindings {
		c, err := a.selected(ctx, t, b)
		if err != nil {
			return adapters.State{}, err
		}
		if c.fingerprint != "" {
			out.Bindings[b.Key()] = c.selection()
			out.Fingerprints[b.Key()] = c.fingerprint
			out.StoredChains[b.Key()] = c.chain
			out.Leaves[b.Key()] = c.leaf
		}
		out.ObjectExists = out.ObjectExists && c.fingerprint == object
	}
	if out.ObjectExists {
		out.ObjectFingerprint = object
	}
	return out, nil
}

func unsupported() error {
	return remote.Errorf(remote.Terminal, "Secrets Manager requires a versioned upload")
}

func (*Adapter) Import(context.Context, adapters.Target, adapters.Request, string) error {
	return unsupported()
}
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return false, unsupported()
}
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return unsupported()
}
func (*Adapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return unsupported()
}
func (*Adapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	return unsupported()
}

func problem(kind remote.Kind, code string) error {
	return cause.With(remote.Errorf(kind, "%s", cause.Sentence(cause.Cause{Code: code}, false)), code, nil)
}
