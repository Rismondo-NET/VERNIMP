package azurekeyvault

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

func TestKeyVaultOnlyImportsByExactName(t *testing.T) {
	target := adapters.Target{Config: map[string]string{"vault_name": "example", "tenant_id": "10000000-0000-4000-8000-000000000001"}}
	query := url.Values{"api-version": {apiVersion}}
	host := "example.vault.azure.net"
	if !allowed(target, host, http.MethodPost, "/certificates/valid-name/import", query) {
		t.Fatal("documented import is refused")
	}
	for _, path := range []string{
		"/certificates/valid-name/delete", "/deletedcertificates/valid-name/purge",
		"/certificates/valid-name/versions/import", "/certificates/name%2Fother/import", "/certificates/../import",
	} {
		if allowed(target, host, http.MethodPost, path, query) {
			t.Errorf("write outside certificate import allowed: %s", path)
		}
	}
	if allowed(target, "other.vault.azure.net", http.MethodPost, "/certificates/valid-name/import", query) ||
		allowed(target, host, http.MethodDelete, "/certificates/valid-name", query) ||
		allowed(target, host, http.MethodPost, "/certificates/valid-name/import", url.Values{"api-version": {apiVersion}, "request": {"other"}}) {
		t.Fatal("unexpected method, origin or query allowed to write")
	}
}
