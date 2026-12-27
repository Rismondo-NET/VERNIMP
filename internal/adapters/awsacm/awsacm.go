// Package awsacm delivers third-party certificates to AWS Certificate Manager.
package awsacm

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	Type         = "aws-acm"
	Kind         = "certificate"
	ParamARN     = "certificate_arn"
	ParamSlot    = "slot"
	regionField  = "region"
	accountField = "account_id"
	serviceField = "consumer_service"
	roleField    = "role_arn"
	domain       = ".amazonaws.com"
	keepsKey     = "ACM replaces a certificate only with one that has the same type and size of key. Under “Import a new certificate” it takes any."
)

var (
	regionPattern     = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]?$`)
	accountPattern    = regexp.MustCompile(`^[0-9]{12}$`)
	arnPattern        = regexp.MustCompile(`^arn:aws:acm:([a-z0-9-]+):([0-9]{12}):certificate/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	rolePattern       = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	slotPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	accessKeyPattern  = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	externalIDPattern = regexp.MustCompile(`^[A-Za-z0-9+=,.@_:/-]+$`)
)

// SlotStore records the import intent and the permanent ACM ARN for each
// first-import slot. It holds no credential or certificate material.
type SlotStore interface {
	ACMInstanceID(context.Context, string, string) (string, error)
	ACMSlot(context.Context, string, string) (tag, arn, pendingFingerprint string, err error)
	ACMSlotByARN(context.Context, string, string) (string, error)
	ACMSlotHasFingerprint(context.Context, string, string, map[string]string, string) (bool, error)
	AdoptACMSlot(context.Context, string, string, string, string) error
	BeginACMSlot(context.Context, string, string, string, string) (bool, error)
	RejectACMSlot(context.Context, string, string, string) error
	ResolveACMSlot(context.Context, string, string, string, string) error
}

type Adapter struct {
	slots    SlotStore
	mu       sync.Mutex
	sessions map[string]cachedSession
}

var _ adapters.AtomicBindingAdapter = (*Adapter)(nil)

func New(slots SlotStore) *Adapter {
	return &Adapter{slots: slots, sessions: make(map[string]cachedSession)}
}

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"In IAM, allow acm:ListCertificates, and DescribeCertificate, GetCertificate, ListTagsForCertificate and ImportCertificate for the certificates you want to renew.",
			"For a first import also allow acm:AddTagsToCertificate, and for a role in another account sts:AssumeRole.",
			"Create an access key. CloudFront takes its certificates from the region us-east-1.",
		},
		SignIn: &adapters.SignIn{Credential: "Access key", Format: `{"access_key_id": "…", "secret_access_key": "…"}`},
		Type:   Type, DisplayName: "AWS Certificate Manager",
		BindingKinds: []adapters.BindingKind{{Kind: Kind, Description: "ACM certificate", Params: []string{ParamARN, ParamSlot}, EndpointOptional: true, PublicEndpoint: true,
			KeepsKey: keepsKey,
			OneOf: []adapters.ParamChoice{
				{Param: ParamSlot, Label: "Import a new certificate", Field: "Name for it", Hint: "Lower-case letters, digits and hyphens. VERNIMP finds the certificate again by this name. Choose it in your load balancer or distribution after the import."},
				{Param: ParamARN, Label: "Replace an imported certificate", Field: "ARN"},
			}}},
		ConfigSchema: []adapters.Field{
			{Name: regionField, Type: "string", Required: true, Description: "AWS region", Hint: "Commercial regions only.", Placeholder: "eu-central-1"},
			{Name: accountField, Type: "string", Required: true, Description: "AWS account ID"},
			{Name: serviceField, Type: "string", Description: "Service", Hint: "Enter regional or cloudfront. Regional is used if you enter none.", Placeholder: "regional"},
			{Name: roleField, Type: "string", Description: "Role ARN", Hint: "A role to assume through the STS endpoint of the region."},
		},
		Capabilities: adapters.Capabilities{
			ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true,
			VerificationPropagationDelay: time.Hour, EventuallyConsistentReadBack: true,
			LossyRollbackNotice: "VERNIMP cannot undo a first import or restore a certificate whose private key it does not hold.",
		},
		Connection: &adapters.Connection{
			Environment: "production", CredentialKind: adapters.SuppliedSecret, OutboundHosts: []string{},
			RejectedCredentialCause: "acm_authentication_failed",
			OutboundHostTemplates: []adapters.HostTemplate{
				{Prefix: "acm.", ConfigKey: regionField, Suffix: domain},
				{Prefix: "sts.", ConfigKey: regionField, Suffix: domain},
			},
		},
	}
}

func commercialRegion(region string) bool {
	return regionPattern.MatchString(region) && !strings.HasPrefix(region, "cn-") &&
		!strings.HasPrefix(region, "us-gov-") && !strings.Contains(region, "-iso")
}

func (*Adapter) CheckConnection(config map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(config))
	for key, value := range config {
		switch key {
		case regionField, accountField, roleField, serviceField:
			out[key] = strings.TrimSpace(value)
		default:
			return nil, errors.New("ACM connection accepts region, account_id, consumer_service and role_arn")
		}
	}
	region, account := out[regionField], out[accountField]
	if !commercialRegion(region) || !accountPattern.MatchString(account) {
		return nil, errors.New("ACM requires a commercial AWS region and a 12-digit account_id")
	}
	switch out[serviceField] {
	case "", "regional":
	case "cloudfront":
		if region != "us-east-1" {
			return nil, errors.New("CloudFront requires ACM in us-east-1")
		}
	default:
		return nil, errors.New("consumer_service must be regional or cloudfront")
	}
	if role := out[roleField]; role != "" {
		match := rolePattern.FindStringSubmatch(role)
		if len(match) != 2 || match[1] != account || strings.Contains(role, "//") || strings.HasSuffix(role, "/") {
			return nil, errors.New("role_arn must identify an IAM role in the configured account")
		}
	}
	return out, nil
}

func (*Adapter) CheckConnectionSecret(config map[string]string, secret vault.Secret) error {
	_, _, err := connectionCredentials(config, secret)
	return err
}

func connectionCredentials(config map[string]string, secret vault.Secret) (sigv4.Credentials, string, error) {
	bad := errors.New("ACM token needs JSON access_key_id and secret_access_key with optional session_token and, for AssumeRole, external_id")
	var body struct {
		ID       string `json:"access_key_id"`
		Key      string `json:"secret_access_key"`
		Session  string `json:"session_token"`
		External string `json:"external_id"`
	}
	if secret.IsZero() || secret.Len() > 32768 {
		return sigv4.Credentials{}, "", bad
	}
	dec := json.NewDecoder(bytes.NewReader(secret.Reveal()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || dec.Decode(new(any)) != io.EOF ||
		!accessKeyPattern.MatchString(body.ID) || body.Key == "" || len(body.Key) > 256 || !visible(body.Key) || !visible(body.Session) ||
		(body.External != "" && (config[roleField] == "" || !validExternalID(body.External))) {
		return sigv4.Credentials{}, "", bad
	}
	return sigv4.Credentials{AccessKeyID: vault.SecretString(body.ID), SecretAccessKey: vault.SecretString(body.Key), SessionToken: vault.SecretString(body.Session)}, body.External, nil
}

func visible(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) == -1
}

func validExternalID(s string) bool {
	return len(s) >= 2 && len(s) <= 1224 && externalIDPattern.MatchString(s)
}

func (*Adapter) CheckPlaceKey(b adapters.Binding, key pki.KeyPolicy) error {
	if b.CurrentKey == "" || b.CurrentKey == "unknown" || key == "" || key == b.CurrentKey {
		return nil
	}
	return cause.With(remote.Errorf(remote.Conflict, "%s", keepsKey), cause.SetupKeyDiffers, map[string]any{
		"reason": keepsKey, "current": b.CurrentKey.Words(),
	})
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind == Kind && len(b.Params) == 1 && (slotPattern.MatchString(b.Params[ParamSlot]) || arnPattern.MatchString(b.Params[ParamARN])) {
		return nil
	}
	return errors.New("enter the ARN of an ACM certificate in this region, or a name of lower-case letters, digits and hyphens")
}

func scopedARN(t adapters.Target, arn string) bool {
	match := arnPattern.FindStringSubmatch(arn)
	return len(match) == 3 && match[1] == t.Config[regionField] && match[2] == t.Config[accountField]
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
		c, err := a.selected(ctx, t, b, false)
		if err != nil {
			return adapters.Plan{}, err
		}
		p := adapters.Place{Key: b.Key()}
		if c.fingerprint != "" {
			p.Current = []string{c.fingerprint}
			p.Replaces, p.ReplacesFingerprint, p.ReplacesNotAfter = c.fingerprint, c.fingerprint, c.leaf.NotAfter
		}
		if c.fingerprint != fp {
			out.ObjectExists = false
			if c.arn == "" {
				out.Changes = append(out.Changes, "Import a new certificate into ACM slot "+b.Params[ParamSlot]+".")
			} else {
				if err := checkReimport(c.leaf, r.Bundle.Leaf, false); err != nil {
					return adapters.Plan{}, err
				}
				out.Changes = append(out.Changes, "Re-import the certificate at "+c.arn+".")
			}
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
		c, err := a.selected(ctx, t, b, true)
		if err != nil {
			return adapters.State{}, err
		}
		if c.fingerprint != "" {
			out.Bindings[b.Key()] = []string{c.fingerprint}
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
	return remote.Errorf(remote.Terminal, "ACM changes a binding through a single ImportCertificate operation")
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

func problem(kind remote.Kind, code, message string) error {
	return cause.With(remote.Errorf(kind, "%s", message), code, nil)
}

func badResponse() error {
	return problem(remote.Retryable, "acm_response_invalid", "AWS did not return recognizable certificate or identity metadata.")
}
