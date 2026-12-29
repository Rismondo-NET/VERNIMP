package awssecrets

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/kubernetesdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type fixture struct {
	*Adapter
	*acmdouble.Secrets
	target    adapters.Target
	binding   adapters.Binding
	old, next adapters.Request
	change    adapters.Change
}

func setup(t *testing.T) *fixture {
	clk := clock.NewFake(time.Unix(1800000000, 0))
	d := acmdouble.StartSecrets(t, clk)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: d.Roots}}
	t.Cleanup(tr.CloseIdleConnections)
	target := adapters.Target{Now: clk.Now, HTTP: &http.Client{Transport: tr}, FixedBaseURLs: d.Origins, Token: vault.SecretString(acmdouble.Token(false)), Config: map[string]string{regionField: acmdouble.Region, accountField: acmdouble.Account}}
	b := adapters.Binding{Kind: Kind, Params: map[string]string{ParamARN: acmdouble.SecretARN}}
	root, k := kubernetesdouble.Issue(t, clk, "root", nil, nil)
	issue := func() adapters.Request {
		leaf, key := kubernetesdouble.Issue(t, clk, "shop.example.test", root, k)
		pem, err := pki.MarshalPKCS8(key)
		if err != nil {
			t.Fatal(err)
		}
		return adapters.Request{Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{root}}, Key: pem}
	}
	old, next := issue(), issue()
	id := token(acmdouble.SecretARN, "original")
	d.Seed(id, vault.NewSecret(encode(old.Bundle, old.Key)))
	return &fixture{New(), d, target, b, old, next, adapters.Change{From: old.Fingerprint, To: next.Fingerprint, Planned: []string{old.Fingerprint, id}, OperationID: "renew"}}
}

func TestRefusalsBeforePromotion(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		kind       remote.Kind
	}{
		{"binary", cause.SecretsForeign, remote.Conflict},
		{"extra", cause.SecretsForeign, remote.Conflict},
		{"duplicate", cause.SecretsForeign, remote.Conflict},
		{"mismatch", cause.SecretsMismatch, remote.Conflict},
		{"deleted", cause.SecretsMissing, remote.Conflict},
		{"missing", cause.SecretsMissing, remote.Conflict},
		{"wrongStage", cause.SecretsChanged, remote.Conflict},
		{"denied", cause.SecretsPermission, remote.Terminal},
		{"throttle", cause.DeviceRateLimited, remote.RateLimited},
		{"kms", cause.SecretsEncryption, remote.Terminal},
		{"encrypt", cause.SecretsEncryption, remote.Terminal},
		{"oversize", cause.SecretsSize, remote.Terminal},
		{"region", cause.SecretsScope, remote.Conflict},
		{"account", cause.SecretsScope, remote.Conflict},
		{"partial", cause.SecretsScope, remote.Conflict},
		{"sameLeaf", cause.SecretsChanged, remote.Conflict},
		{"race", cause.SecretsChanged, remote.Conflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			f.Fault(tc.name)
			id := f.change.Planned[1]
			switch tc.name {
			case "extra", "duplicate":
				prefix := `{"other":"sensitive",`
				if tc.name == "duplicate" {
					prefix = `{"tls.key":"sensitive",`
				}
				f.Seed(id, vault.SecretString(prefix+string(encode(f.old.Bundle, f.old.Key)[1:])))
			case "mismatch":
				f.Seed(id, vault.NewSecret(encode(f.old.Bundle, f.next.Key)))
			case "oversize":
				for len(f.next.Bundle.Chain) < 150 {
					f.next.Bundle.Chain = append(f.next.Bundle.Chain, f.next.Bundle.Chain[0])
				}
			case "region":
				f.target.Config[regionField] = "us-west-2"
			case "account":
				f.binding.Params[ParamARN] = strings.Replace(acmdouble.SecretARN, acmdouble.Account, "123456789012", 1)
			case "partial":
				f.binding.Params[ParamARN] = strings.TrimSuffix(acmdouble.SecretARN, "-aBc123")
			case "sameLeaf":
				f.Seed(token(acmdouble.SecretARN, "other"), vault.NewSecret(encode(f.old.Bundle, f.old.Key)))
			}
			err := f.Upload(t.Context(), f.target, f.binding, f.change, f.next)
			if err == nil || cause.Of(err).Code != tc.code || remote.KindOf(err) != tc.kind {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
			if strings.Contains(err.Error(), acmdouble.InitialKey) || strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatal("remote material escaped")
			}
			_, _, _, puts, moves := f.State()
			if moves != 0 || puts != 0 && tc.name != "encrypt" && tc.name != "race" {
				t.Fatal("refusal came after a write")
			}
		})
	}
}

func TestRollbackRequiresRecordedVersion(t *testing.T) {
	for _, fault := range []string{"gone", "substitute"} {
		t.Run(fault, func(t *testing.T) {
			f := setup(t)
			if fault == "substitute" {
				f.Seed(token(acmdouble.SecretARN, "substitute"), vault.NewSecret(encode(f.old.Bundle, f.old.Key)))
			}
			f.Seed(token(acmdouble.SecretARN, "renew"), vault.NewSecret(encode(f.next.Bundle, f.next.Key)))
			f.Fault(fault)
			c := adapters.Change{Restoring: true, DeliveredVersion: token(acmdouble.SecretARN, "renew"), From: f.next.Fingerprint, To: f.old.Fingerprint, Planned: f.change.Planned, OperationID: "restore"}
			err := f.Upload(t.Context(), f.target, f.binding, c, f.old)
			if err == nil || cause.Of(err).Code != cause.SecretsPrevious {
				t.Fatalf("unavailable previous version: %v", err)
			}
			if _, _, _, puts, moves := f.State(); puts+moves != 0 {
				t.Fatal("rollback changed the wrong version")
			}
		})
	}
}

func TestTokenCollisionAndReplay(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	id := token(acmdouble.SecretARN, f.change.OperationID)
	in := put{acmdouble.SecretARN, id, wireSecret{vault.NewSecret(encode(f.old.Bundle, f.old.Key))}, []string{staged}}
	for range 2 {
		if err := f.call(ctx, f.target, in, &struct{}{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, n, _, _ := f.State(); n != 2 {
		t.Fatal("replay created a second version")
	}
	in.SecretString = wireSecret{vault.NewSecret(encode(f.next.Bundle, f.next.Key))}
	if err := f.call(ctx, f.target, in, &struct{}{}); remote.KindOf(err) != remote.Conflict {
		t.Fatal("token accepted different content")
	}
	if err := f.Upload(ctx, f.target, f.binding, f.change, f.next); remote.KindOf(err) != remote.Conflict {
		t.Fatal("promoted a staged token with the wrong fingerprint")
	}
}

// A successful Put can be visible later to Get. A read miss must keep the
// operation ID so that the next attempt finishes the same version.
func TestStagedVersionNotYetVisible(t *testing.T) {
	f := setup(t)
	f.Fault("lag")
	ctx := t.Context()
	if err := f.Upload(ctx, f.target, f.binding, f.change, f.next); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("discarded intent after a delayed read: %v", err)
	}
	out, err := f.UploadOutcome(ctx, f.target, f.binding, f.change)
	if err != nil || out.Ended {
		t.Fatal("the staged version was mistaken for the current one")
	}
	if err := f.Upload(ctx, f.target, f.binding, f.change, f.next); err != nil {
		t.Fatal(err)
	}
	now, previous, n, puts, moves := f.State()
	if now != token(acmdouble.SecretARN, f.change.OperationID) || previous != f.change.Planned[1] || n != 2 || puts != 1 || moves != 1 {
		t.Fatal("a delayed read lost the conditional move or created another version")
	}
}

// Both reads can be older than the write. The label then still shows on the
// version of the last renewal, which is no sign of another writer.
func TestStagedLabelNotYetVisible(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	if err := f.Upload(ctx, f.target, f.binding, f.change, f.next); err != nil {
		t.Fatal(err)
	}
	current, _, _, _, _ := f.State()
	c := adapters.Change{From: f.next.Fingerprint, To: f.old.Fingerprint, Planned: []string{f.next.Fingerprint, current}, OperationID: "second"}
	f.Fault("staleLabels")
	if err := f.Upload(ctx, f.target, f.binding, c, f.old); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("a stale label ended the operation: %v", err)
	}
	f.Fault("")
	if err := f.Upload(ctx, f.target, f.binding, c, f.old); err != nil {
		t.Fatal(err)
	}
	if now, previous, n, puts, moves := f.State(); now != token(acmdouble.SecretARN, c.OperationID) || previous != current || n != 3 || puts != 2 || moves != 2 {
		t.Fatal("the next attempt did not finish the same version")
	}
}

func TestDisplacedStage(t *testing.T) {
	f := setup(t)
	for _, op := range []string{"renew", "other"} {
		f.Fault("after")
		c := f.change
		c.OperationID = op
		if err := f.Upload(t.Context(), f.target, f.binding, c, f.next); err == nil || remote.KindOf(err) != remote.Unknown {
			t.Fatalf("stage %s: %v", op, err)
		}
	}
	if err := f.Upload(t.Context(), f.target, f.binding, f.change, f.next); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("displaced operation still pending: %v", err)
	}
	c := f.change
	c.OperationID = "other"
	if err := f.Upload(t.Context(), f.target, f.binding, c, f.next); err != nil {
		t.Fatal(err)
	}
	if now, _, n, _, moves := f.State(); now != token(acmdouble.SecretARN, c.OperationID) || n != 3 || moves != 1 {
		t.Fatal("the displaced operation took the label back")
	}
}

func TestDuplicateSecretIsWiped(t *testing.T) {
	var s wireSecret
	if err := json.Unmarshal([]byte(`"first"`), &s); err != nil {
		t.Fatal(err)
	}
	saved := s.Secret
	if err := json.Unmarshal([]byte(`"second"`), &s); err == nil || !saved.IsZero() {
		t.Fatal("duplicate value accepted or first copy retained")
	}
}

func TestAWSAdvice(t *testing.T) {
	for _, tc := range []struct{ service, body, want string }{
		{"sts", `<ErrorResponse><Error><Code>RequestExpired</Code></Error></ErrorResponse>`, cause.SecretsAuthentication},
		{"secretsmanager", `{"__type":"RequestExpired"}`, cause.SecretsAuthentication},
		{"secretsmanager", `{"__type":"InvalidRequestException"}`, "aws_secrets_invalid_request"},
	} {
		res := &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(tc.body))}
		if err := status(adapters.Target{}, res, "", tc.service, false); cause.Of(err).Code != tc.want {
			t.Errorf("%s: want %s, got %v", tc.service, tc.want, err)
		}
	}
}
