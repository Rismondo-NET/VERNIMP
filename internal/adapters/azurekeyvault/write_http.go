package azurekeyvault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const maxResponse = 2 << 20

// allowed is the entire Key Vault request surface. Writes use only the exact
// certificate import route. No secret, key, policy, delete or purge routes.
func allowed(t adapters.Target, host, method, path string, q url.Values) bool {
	if host == loginHost {
		tenant := t.Config[tenantField]
		return method == http.MethodPost && guid.MatchString(tenant) && path == "/"+tenant+tokenSuffix && len(q) == 0
	}
	if !vaultName.MatchString(t.Config[vaultField]) || host != t.Config[vaultField]+vaultSuffix ||
		len(q["api-version"]) != 1 || q.Get("api-version") != apiVersion {
		return false
	}
	if path == certificates && method == http.MethodGet {
		for key, values := range q {
			switch key {
			case "api-version":
			case "maxresults":
				if len(values) != 1 || (values[0] != "1" && values[0] != "25") {
					return false
				}
			case "$skiptoken":
				if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 4096 {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	rest, ok := strings.CutPrefix(path, certificates+"/")
	name, operation, extra := strings.Cut(rest, "/")
	if !ok || !certName.MatchString(name) || len(q) != 1 {
		return false
	}
	switch method {
	case http.MethodGet:
		return !extra || versionID.MatchString(operation)
	case http.MethodPost:
		return extra && operation == "import"
	default:
		return false
	}
}

func origin(t adapters.Target, host string) (*url.URL, error) {
	if t.FixedBaseURLs == nil {
		return &url.URL{Scheme: "https", Host: host}, nil
	}
	u, err := url.Parse(t.FixedBaseURLs[host])
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Path != "" ||
		u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, problem(remote.Terminal, "keyvault_request_refused", "The Key Vault test origin must be a loopback HTTPS origin.")
	}
	return u, nil
}

func exchange(ctx context.Context, t adapters.Target, host, method, path string, q url.Values, payload []byte, bearer vault.Secret, out any) (int, error) {
	var body io.ReadCloser
	if len(payload) > 0 {
		body = adapters.NewSensitiveRequestBody(payload)
		defer body.Close()
	}
	if !allowed(t, host, method, path, q) || t.HTTP == nil || t.Now == nil ||
		(host == loginHost) != bearer.IsZero() || (method == http.MethodPost) != (len(payload) > 0) {
		return 0, problem(remote.Terminal, "keyvault_request_refused", "The Key Vault request falls outside the adapter allowlist.")
	}
	u, err := origin(t, host)
	if err != nil {
		return 0, err
	}
	u.Path, u.RawQuery = path, q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return 0, problem(remote.Terminal, "keyvault_request_refused", "The Key Vault request could not be constructed.")
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Accept", "application/json")
	if host == loginHost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req.Header.Set("Authorization", "Bearer "+string(bearer.Reveal()))
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	write := host != loginHost && method == http.MethodPost
	client := *t.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			return 0, problem(remote.Terminal, "keyvault_request_refused", "The network guard refused the Key Vault request.")
		}
		if write {
			return 0, problem(remote.Unknown, "keyvault_import_unconfirmed", "The Key Vault import answer was lost. VERNIMP will read the current version before doing anything else.")
		}
		return 0, problem(remote.Retryable, "keyvault_unavailable", "The Azure service did not answer the read or sign-in.")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, statusError(t, host, res, write)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	defer clear(raw)
	if err != nil || len(raw) > maxResponse || json.Unmarshal(raw, out) != nil {
		if write {
			return res.StatusCode, problem(remote.Unknown, "keyvault_import_unconfirmed", "Key Vault accepted the import request but its answer could not be read.")
		}
		return res.StatusCode, shape()
	}
	return res.StatusCode, nil
}

func statusError(t adapters.Target, host string, res *http.Response, write bool) error {
	// Azure error descriptions may contain submitted material. Only the status
	// and fixed diagnostic text leave the adapter.
	message, code := "Key Vault refused the certificate operation", "keyvault_operation_refused"
	if host == loginHost {
		message, code = "Entra refused Key Vault sign-in. Check the tenant, client and registered credential", "keyvault_authentication_failed"
	} else if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		message, code = "Key Vault refused access. Check certificate permissions and the vault's network settings", "keyvault_permission_denied"
	} else if res.StatusCode == http.StatusNotFound && !write {
		var failure struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&failure) == nil && failure.Error.Code == "CertificateNotFound" {
			code = "keyvault_certificate_missing"
		}
	}
	remoteErr := remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), t.Now(), net.JoinHostPort(host, "443"), message, write)
	if host == loginHost && res.StatusCode == http.StatusBadRequest {
		remoteErr.Kind = remote.Unauthorized
	}
	if write && res.StatusCode >= 200 && res.StatusCode < 400 {
		remoteErr.Kind, code = remote.Unknown, "keyvault_import_unconfirmed"
	}
	if remoteErr.Kind == remote.RateLimited {
		code = cause.DeviceRateLimited
	}
	return cause.With(remoteErr, code, map[string]any{"httpStatus": res.StatusCode})
}
