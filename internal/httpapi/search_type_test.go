package httpapi

import (
	"database/sql"
	"maps"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/azurekeyvault"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The console offers Renew and Replace credential in the search only where the
// page of the object does. It reads that from the type of a result.
func TestSearchSaysHowACertificateIsRenewedAndAConnectionSignsIn(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 0)
	s.Service.Adapters = adapters.NewRegistry(fortios.New(), entra.New(), azurekeyvault.New(), hostagent.New(), vernimpconsole.New())
	if _, err := s.db().ExecContext(t.Context(), `INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('3','csr',x'00')`); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, c := range []struct {
		id, adapter, kind, want string
	}{
		{"device", fortios.New().Manifest().Type, "", adapters.SuppliedSecret},
		{"tenant", entra.New().Manifest().Type, "", adapters.CertificateAssertion},
		{"vault", azurekeyvault.New().Manifest().Type, "", adapters.CertificateAssertion},
		{"vaultsecret", azurekeyvault.New().Manifest().Type, adapters.SuppliedSecret, adapters.SuppliedSecret},
		{"agent", hostagent.New().Manifest().Type, "", ""},
		{"console", vernimpconsole.New().Manifest().Type, "", ""},
		{"unknown", "nolongerthere", "", ""},
	} {
		p := store.ConnectionProfile{ID: c.id, Name: "signs " + c.id, Adapter: c.adapter, Host: c.id + ".invalid", Port: 443, Environment: "lab"}
		if c.kind != "" {
			p.Config = map[string]string{"credential_kind": c.kind}
		}
		if err := s.Service.DB.Tx(t.Context(), func(tx *sql.Tx) error { return store.CreateConnectionProfile(t.Context(), tx, p) }); err != nil {
			t.Fatal(err)
		}
		want[c.id] = c.want
	}
	types := func(kind, query string) map[string]string {
		t.Helper()
		_, body, err := s.search(&call{r: httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/search?limit=50&kind="+kind+"&q="+query, nil), user: store.User{Role: string(authz.Admin)}})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, g := range body.(map[string]any)["groups"].([]searchGroup) {
			for _, r := range g.Results {
				out[r.ID] = r.Type
			}
		}
		return out
	}
	if got := types("connection", "signs"); !maps.Equal(got, want) {
		t.Errorf("connections sign in with %v, want %v", got, want)
	}
	renewed := map[string]string{"0": "", "1": "", "2": "", "3": "csr", "4": "", "5": "", "6": "", "7": ""}
	if got := types("certificate", "cert"); !maps.Equal(got, renewed) {
		t.Errorf("certificates are enrolled through %v, want %v", got, renewed)
	}
}
