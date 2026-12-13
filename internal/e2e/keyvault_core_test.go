package e2e_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

type fixedSecretAdapter struct{ adapters.Adapter }

func (fixedSecretAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "fixed-secret-test", Connection: &adapters.Connection{
		Environment: "production", CredentialKind: adapters.CertificateAssertion,
		AlternativeCredentialKinds: []string{adapters.SuppliedSecret}, OutboundHosts: []string{"login.microsoftonline.com"},
		OutboundHostTemplates: []adapters.HostTemplate{{ConfigKey: "vault", Suffix: ".vault.azure.net"}},
	}}
}

func (fixedSecretAdapter) CheckConnection(config map[string]string) (map[string]string, error) {
	return config, nil
}

func (fixedSecretAdapter) Identity(_ context.Context, target adapters.Target) (string, error) {
	if target.Token.IsZero() || !target.AssertionKey.IsZero() || target.HTTP == nil {
		return "", errors.New("connection did not deliver the sealed secret through the guarded target")
	}
	return "fixed-test-identity", nil
}

func TestCloudFixedSecretProfile(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	a := fixedSecretAdapter{}
	registry := adapters.NewRegistry(a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	config := map[string]string{"credential_kind": adapters.SuppliedSecret, "vault": "example"}
	input := map[string]any{"adapter": a.Manifest().Type, "name": "Fixed secret", "config": config}
	c.must(400, "POST", "/api/v1/connection-profiles", input)
	input["token"] = "synthetic-fixed-profile-secret"
	for _, hostile := range []string{"other.example", "169.254.169.254", "example/secret", "a@other"} {
		config["vault"] = hostile
		c.must(400, "POST", "/api/v1/connection-profiles", input)
	}
	config["vault"] = "example"
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", input))
	path := "/api/v1/connection-profiles/" + conn
	c.must(204, "POST", path+"/test-connection", nil)
	c.must(400, "POST", path+"/credential-certificate/prepare", nil)
	replace := map[string]any{"token": "synthetic-fixed-replacement"}
	w.refusedFor(c, "PUT", path+"/credential", replace, "credential_replace")
	w.singleUse(c, "credential_replace", [2]string{"connection_profile", conn})
	c.must(204, "PUT", path+"/credential", replace)
	c.must(204, "POST", path+"/test-connection", nil)
}
