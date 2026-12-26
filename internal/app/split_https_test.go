package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type splitTeamProof struct {
	Base, Original, Added, OriginalTeam, AddedTeam string
}

// Model a reload notification while the server owns an active platform
// and a freshly created cell awaits admission. No configuration is edited.
func stopWithPreparedTenant(t *testing.T, a *App, storage splitRuntimeStore, opt Options) [32]byte {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	reload := make(chan struct{})
	close(reload)
	a.consoleAddressReload = reload
	confirmed, requested, err := storage.serve(t.Context(), a, opt, listener)
	splitCheck(t, err)
	if !requested || confirmed == [32]byte{} || a.initialPair != nil {
		t.Fatal("reload failed to confirm a stop with the prepared tenant")
	}
	return confirmed
}

// Exercise the real split server and its scheduler only on a local socket.
// The sole trust root is the original installation's synthetic internal CA.
func checkMigratedHTTPS(t *testing.T, a *App, password, original, added string) splitTeamProof {
	return checkTenantHTTPS(t, a, password, original, added, nil)
}

func checkTenantHTTPS(t *testing.T, a *App, password, original, added string, existing *splitTeamProof) splitTeamProof {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	defer listener.Close()
	ctx, cancel := clock.WithTimeout(t.Context(), 10*time.Minute)
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, listener) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("migrated HTTPS server failed: %v", err)
		}
	}()
	return exerciseTenantHTTPS(t, ctx, listener, a, password, original, added, existing)
}

func exerciseTenantHTTPS(t *testing.T, ctx context.Context, listener net.Listener, a *App, password, original, added string, existing *splitTeamProof) splitTeamProof {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Time: a.Service.Clock.Now,
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	origin := "https://" + listener.Addr().String()
	for path, marker := range map[string]string{"/": "views-settings.js", "/views-settings.js": "settings-tenants", "/app.js": "activeTenantId"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		splitCheck(t, err)
		res, err := client.Do(req)
		splitCheck(t, err)
		body, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		splitCheck(t, res.Body.Close())
		if err != nil || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.StatusCode != 200 || !bytes.Contains(body, []byte(marker)) ||
			res.Header.Get("Cache-Control") != "no-store" || len(res.Cookies()) != 0 {
			t.Fatalf("supervised console unavailable at %s", path)
		}
	}
	type session struct {
		ActiveTenantID, CSRFToken string
		PlatformAdmin             bool
		TenantIDs                 []string
		cookie                    *http.Cookie
	}
	call := func(method, path string, body map[string]string, current session, tenant string, want int, out any) {
		t.Helper()
		var data []byte
		if body != nil {
			var err error
			data, err = json.Marshal(body)
			splitCheck(t, err)
			defer clear(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+"/api/v1/"+path, bytes.NewReader(data))
		splitCheck(t, err)
		req.Header.Set("Origin", origin)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if current.cookie != nil {
			req.AddCookie(current.cookie)
			req.Header.Set(httpapi.CSRFHeader, current.CSRFToken)
			req.Header.Set(httpapi.TenantHeader, tenant)
		}
		res, err := client.Do(req)
		splitCheck(t, err)
		defer res.Body.Close()
		if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.StatusCode != want {
			t.Fatalf("HTTPS %s %s returned %d, want %d with verified TLS", method, path, res.StatusCode, want)
		}
		if out == nil {
			_, err := io.Copy(io.Discard, res.Body)
			splitCheck(t, err)
			return
		}
		splitCheck(t, json.NewDecoder(res.Body).Decode(out))
		next, ok := out.(*session)
		if !ok {
			return
		}
		if !next.PlatformAdmin || len(next.TenantIDs) != 2 || next.CSRFToken == "" {
			t.Fatal("expected a two-tenant platform administrator")
		}
		for _, cookie := range res.Cookies() {
			if cookie.Name == httpapi.CookieName {
				if next.cookie != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure {
					t.Fatal("invalid session cookie")
				}
				next.cookie = cookie
			}
		}
		if next.cookie == nil {
			t.Fatal("missing session cookie")
		}
	}
	type team struct{ ID, Name string }
	const name = "Synthetic team"
	create := func(current session) string {
		t.Helper()
		var created team
		call(http.MethodPost, "teams", map[string]string{"name": name}, current, current.ActiveTenantID, 201, &created)
		if created.ID == "" {
			t.Fatal("missing team ID")
		}
		return created.ID
	}
	check := func(current session, id string) {
		t.Helper()
		var list struct{ Teams []team }
		call(http.MethodGet, "teams", nil, current, current.ActiveTenantID, 200, &list)
		if len(list.Teams) != 1 || list.Teams[0] != (team{id, name}) {
			t.Fatal("expected only the active tenant's team")
		}
	}
	var first, next, back session
	call(http.MethodPost, "session", map[string]string{"username": "admin", "password": password}, session{}, "", 200, &first)
	if existing != nil {
		// Resume at the last successful selection supplied by the caller.
		if first.ActiveTenantID != original {
			t.Fatal("resumed session lost the last selected tenant")
		}
		check(first, existing.OriginalTeam)
		call(http.MethodPost, "session/switch", map[string]string{"tenantId": added}, first, original, 200, &next)
		if next.ActiveTenantID != added || next.cookie.Value == first.cookie.Value || next.CSRFToken == first.CSRFToken {
			t.Fatal("resumed session did not rotate")
		}
		call(http.MethodGet, "teams", nil, first, original, 401, nil)
		call(http.MethodGet, "teams", nil, next, original, 409, nil)
		check(next, existing.AddedTeam)
		call(http.MethodDelete, "session", nil, next, added, 204, nil)
		return *existing
	}
	// The preceding successful switch made the added tenant the preference.
	if first.ActiveTenantID != added {
		t.Fatal("login lost the last successful tenant")
	}
	call(http.MethodGet, "certificates", nil, first, added, 200, nil)
	addedTeam := create(first)
	check(first, addedTeam)
	call(http.MethodPost, "session/switch", map[string]string{"tenantId": original}, first, added, 200, &next)
	if next.ActiveTenantID != original || next.cookie.Value == first.cookie.Value || next.CSRFToken == first.CSRFToken {
		t.Fatal("session did not rotate on switch")
	}
	call(http.MethodGet, "certificates", nil, first, added, 401, nil)
	call(http.MethodGet, "certificates", nil, next, added, 409, nil)
	call(http.MethodPost, "teams", map[string]string{"name": "Stale tab"}, next, added, 409, nil)
	call(http.MethodGet, "certificates", nil, next, original, 200, nil)
	originalTeam := create(next)
	if originalTeam == addedTeam {
		t.Fatal("tenant team IDs unexpectedly match")
	}
	check(next, originalTeam)
	call(http.MethodPost, "session/switch", map[string]string{"tenantId": added}, next, original, 200, &back)
	if back.ActiveTenantID != added {
		t.Fatal("switch back did not select the added tenant")
	}
	check(back, addedTeam)
	call(http.MethodDelete, "session", nil, back, added, 204, nil)
	call(http.MethodGet, "session", nil, back, added, 401, nil)
	return splitTeamProof{a.splitBase, original, added, originalTeam, addedTeam}
}

// A fresh process reads the closed databases without the server's routing
// table. This also catches a consistent swap of both read and write routes.
func (p splitTeamProof) checkFiles(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	platform := filepath.Join(filepath.Dir(p.Base), "platform.db")
	added, err := cellpath.CellPath(p.Base, store.Tenant{ID: p.Added, Generation: 1})
	splitCheck(t, err)
	locks, err := instancelock.AcquireOfflineSet(platform+".lock", []string{p.Base + ".lock", added + ".lock"}, nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, locks.Release()) }()
	for _, file := range []struct{ path, tenant, team string }{
		{platform, "", ""},
		{p.Base, p.Original, p.OriginalTeam},
		{added, p.Added, p.AddedTeam},
	} {
		db, err := store.OpenReadOnly(ctx, file.path)
		splitCheck(t, err)
		role, roleErr := store.GetDatabaseRole(ctx, db.SQL())
		teams, listErr := store.ListTeams(ctx, db.SQL())
		splitCheck(t, db.Close())
		splitCheck(t, roleErr)
		splitCheck(t, listErr)
		if file.tenant == "" {
			if role.Role != "platform" || len(teams) != 0 {
				t.Fatal("expected a platform without teams")
			}
		} else if role.Role != "tenant" || role.TenantID != file.tenant || len(teams) != 1 || teams[0].ID != file.team {
			t.Fatal("team stored in wrong tenant database")
		}
	}
}
