package azuredns

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestCertificateAndWorkloadIdentityUseAnAssertion(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	raw := []byte(testCredential)
	var c credential
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Secret = ""
	for _, mode := range []string{"certificate", "certificate-pem", "managed-identity"} {
		t.Run(mode, func(t *testing.T) {
			assertions := make(chan string, 1)
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assertions <- r.FormValue("client_assertion")
				if r.FormValue("client_assertion_type") != clientassert.Type || r.FormValue("client_secret") != "" ||
					r.FormValue("scope") != "https://management.azure.com/.default" || r.FormValue("grant_type") != "client_credentials" {
					t.Error("unexpected client assertion request")
				}
				_, _ = w.Write([]byte(`{"access_token":"synthetic-bearer","token_type":"Bearer","expires_in":3600}`))
			}))
			defer s.Close()
			c.Authentication = mode
			c.Certificate, c.Key = "", ""
			if strings.HasPrefix(mode, "certificate") {
				c.Authentication = "certificate"
				cert, key, err := clientassert.NewCertificate("Azure DNS test", now)
				if err != nil {
					t.Fatal(err)
				}
				defer key.Zero()
				block, _ := pem.Decode(key.Reveal())
				if block == nil {
					t.Fatal("test signing key was not in PEM format")
				}
				defer clear(block.Bytes)
				c.Certificate, c.Key = cert, base64.StdEncoding.EncodeToString(block.Bytes)
				if mode == "certificate-pem" {
					c.Key = string(key.Reveal())
				}
			} else {
				path := filepath.Join(t.TempDir(), "projected-token")
				if err := os.WriteFile(path, []byte("synthetic.workload.assertion"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("AZURE_FEDERATED_TOKEN_FILE", path)
			}
			encoded, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			p, err := newProvider(s.URL, s.URL, vault.NewSecret(encoded), azureTestEnv(now))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.auth.token(t.Context()); err != nil {
				t.Fatal(err)
			}
			got := <-assertions
			if mode == "managed-identity" && got != "synthetic.workload.assertion" {
				t.Fatal("request did not exchange the projected workload token")
			}
			if strings.HasPrefix(mode, "certificate") {
				parts := strings.Split(got, ".")
				if len(parts) != 3 {
					t.Fatal("request had no signed JWT")
				}
				payload, err := base64.RawURLEncoding.DecodeString(parts[1])
				if err != nil || !strings.Contains(string(payload), s.URL+"/"+c.Tenant+"/oauth2/v2.0/token") {
					t.Fatal("assertion audience did not match the token endpoint")
				}
			}
		})
	}
}

func azureTestEnv(now time.Time) dnsprovider.Env {
	return dnsprovider.Env{
		Zones: []string{testZone}, Guard: &netguard.Guard{}, Policy: netguard.Policy{AllowLoopback: true},
		Now: func() time.Time { return now },
	}
}

type resolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestCloudEndpointsAreFixedAndMetadataAddressesAreRefused(t *testing.T) {
	for _, cloud := range []struct{ name, arm, login string }{
		{"public", "management.azure.com", "login.microsoftonline.com"},
		{"us-government", "management.usgovcloudapi.net", "login.microsoftonline.us"},
		{"china", "management.chinacloudapi.cn", "login.chinacloudapi.cn"},
	} {
		t.Run(cloud.name, func(t *testing.T) {
			env := azureTestEnv(time.Unix(1_800_000_000, 0))
			env.Guard.Resolver = resolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
				if host != cloud.login {
					t.Errorf("resolved unexpected host %q", host)
				}
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			})
			config := strings.TrimSuffix(testCredential, "}") + `,"cloud":"` + cloud.name + `"}`
			p, err := Definition().New(vault.SecretString(config), env)
			if err != nil {
				t.Fatal(err)
			}
			got := p.Hosts()
			if !slices.Equal(got, []string{cloud.arm, cloud.login}) {
				t.Fatalf("allowed hosts: %v", got)
			}
			arm := p.(*provider)
			if arm.path.Scheme != "https" || arm.auth.url.Scheme != "https" {
				t.Fatal("production Azure DNS endpoint is not HTTPS")
			}
			if err := p.Present(t.Context(), challenge, "ours"); remote.KindOf(err) != remote.Terminal {
				t.Fatalf("metadata DNS reply was not blocked: %v", err)
			}
		})
	}
}

func TestAzureTokenEndpointRejectsAnUntrustedTLSCertificate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	certPEM, key, err := clientassert.NewCertificate("TLS double", now)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	cert, err := tls.X509KeyPair([]byte(certPEM), key.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("an untrusted TLS endpoint received the credential")
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	defer s.Close()
	p, err := DefinitionForTest(s.URL, s.URL).New(vault.SecretString(testCredential), azureTestEnv(now))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Present(t.Context(), challenge, "ours"); remote.KindOf(err) != remote.Retryable {
		t.Fatalf("untrusted TLS was not refused: %v", err)
	}
}

func TestAzureTokenRejectsNonBearerType(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/token") {
			t.Error("ARM received a non-Bearer token")
		}
		_, _ = w.Write([]byte(`{"access_token":"synthetic-token","token_type":"Basic","expires_in":3600}`))
	}))
	defer s.Close()
	p, err := DefinitionForTest(s.URL, s.URL).New(vault.SecretString(testCredential), azureTestEnv(time.Unix(1_800_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Present(t.Context(), challenge, "ours"); remote.KindOf(err) != remote.Retryable {
		t.Fatalf("non-Bearer token: %v", err)
	}
}

func TestAzureResourceGroupNameAllowsLettersAndRejectsPathComponents(t *testing.T) {
	env := azureTestEnv(time.Unix(1_800_000_000, 0))
	for _, invalid := range []string{"a/b", "one%2ftwo", "..", "one."} {
		config := strings.Replace(testCredential, "dns-test", invalid, 1)
		if _, err := Definition().New(vault.SecretString(config), env); err == nil {
			t.Errorf("accepted invalid resource group %q", invalid)
		}
	}
	config := strings.Replace(testCredential, "dns-test", "München_１", 1)
	if _, err := Definition().New(vault.SecretString(config), env); err != nil {
		t.Fatal(err)
	}
}

func TestTokenEndpointDoesNotFollowRedirectsOrReturnServiceContent(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/capture" {
			t.Error("token client followed a redirect")
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Location", "/capture")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = w.Write([]byte("synthetic-secret"))
	}))
	defer s.Close()
	env := azureTestEnv(time.Unix(1_800_000_000, 0))
	p, err := DefinitionForTest(s.URL, s.URL).New(vault.SecretString(testCredential), env)
	if err != nil {
		t.Fatal(err)
	}
	err = p.Present(t.Context(), challenge, "ours")
	if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("token redirect did not produce a sanitized error")
	}
	u, _ := url.Parse("https://169.254.169.254/")
	if _, err := call(t.Context(), env.Client(u.Hostname()), http.MethodGet, u, vault.Secret{}, "", nil, "", ""); err == nil {
		t.Fatal("the general guard allowed the metadata IP")
	}
}
