package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Include every column, even ones omitted from the service's public views.
// Keep the original value types and compare CSR bytes without logging them.
type manualRows map[string]map[string]any

func readManualRows(t *testing.T, q store.Querier) manualRows {
	t.Helper()
	got := manualRows{}
	for _, table := range []string{"certificates", "ca_profiles", "manual_certificate_profiles", "manual_certificate_requests"} {
		rows, err := q.QueryContext(t.Context(), "SELECT * FROM main."+table)
		splitCheck(t, err)
		cols, err := rows.Columns()
		splitCheck(t, err)
		if !rows.Next() {
			_ = rows.Close()
			t.Fatalf("missing row in %s", table)
		}
		values := make([]any, len(cols))
		for i := range cols {
			values[i] = new(any)
		}
		splitCheck(t, rows.Scan(values...))
		got[table] = map[string]any{}
		for i, name := range cols {
			got[table][name] = *values[i].(*any)
		}
		if rows.Next() {
			_ = rows.Close()
			t.Fatalf("unexpected second row in %s", table)
		}
		splitCheck(t, rows.Err())
		splitCheck(t, rows.Close())
	}
	return got
}

func (original manualRows) check(t *testing.T, q store.Querier) {
	t.Helper()
	got := readManualRows(t, q)
	if len(original) != len(got) {
		t.Fatal("missing source inventory")
	}
	for table, row := range original {
		if !reflect.DeepEqual(row, got[table]) {
			t.Fatalf("changed manual inventory in %s", table)
		}
	}
}

func (original manualRows) checkAPI(t *testing.T, a *App, in manualInput, tenant string, v store.Version) {
	t.Helper()
	ctx := t.Context()
	secret := vault.SecretString(in.Password)
	session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
	secret.Zero()
	splitCheck(t, err)
	if session.User.ID != in.Admin || !session.PlatformAdmin || session.ActiveTenantID != tenant || !slices.Equal(session.TenantIDs, []string{tenant}) {
		t.Fatal("wrong migrated identity or tenant")
	}
	handler := a.API.Handler()
	get := func(path string) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://"+a.Config.AllowedHosts[0]+"/api/v1/certificates"+path, nil).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: session.Token})
		req.Header.Set(httpapi.TenantHeader, tenant)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("migrated certificate GET returned %d", res.Code)
		}
		return res.Body.Bytes()
	}
	read := func(path string, dst any) {
		t.Helper()
		if json.Unmarshal(get(path), dst) != nil {
			t.Fatal("invalid certificate response")
		}
	}
	type view struct {
		ID, Name, Environment, CAProfileID, KeyPolicy string
		Names                                         []string
		RenewBeforeDays, CurrentVersion               int
		Versions                                      []struct{ ID, Fingerprint, Serial string }
	}
	var list struct{ Certificates []view }
	read("", &list)
	if len(list.Certificates) != 1 {
		t.Fatal("unexpected tenant inventory")
	}
	var detail view
	read("/"+v.CertificateID, &detail)
	for _, got := range []view{list.Certificates[0], detail} {
		if got.ID != v.CertificateID || got.Name != "Sample" || !slices.Equal(got.Names, []string{"manual.example.test"}) ||
			got.Environment != store.EnvStaging || got.CAProfileID != "manual-csr-staging" ||
			got.KeyPolicy != string(pki.ECDSAP256) || got.RenewBeforeDays != 30 || got.CurrentVersion != 1 {
			t.Fatal("wrong certificate in tenant API")
		}
	}
	if len(detail.Versions) != 1 || detail.Versions[0].ID != v.ID || detail.Versions[0].Fingerprint != v.Fingerprint || detail.Versions[0].Serial != v.Serial {
		t.Fatal("wrong tenant version details")
	}
	var manual monitor.ManualCertificate
	read("/"+v.CertificateID+"/manual", &manual)
	if manual.ID != v.CertificateID || manual.Name != detail.Name || !slices.Equal(manual.Names, detail.Names) || manual.Environment != detail.Environment ||
		manual.KeyPolicy != detail.KeyPolicy || manual.RenewBeforeDays != 30 || manual.Paused || manual.Pending != nil || manual.RenewalCSRCancelled ||
		len(manual.VersionTrust) != 1 || manual.VersionTrust[v.ID] != (store.ManualVersionTrust{ChainTrust: store.ManualTrustEnvironment}) {
		t.Fatal("manual certificate state changed")
	}
	der, err := pki.DecodeCSRPEM(get("/" + v.CertificateID + "/manual/requests/" + v.OrderID))
	splitCheck(t, err)
	if want, ok := original["manual_certificate_requests"]["csr_der"].([]byte); !ok || !bytes.Equal(der, want) {
		t.Fatal("tenant download changed the signed CSR")
	}
	splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
}
