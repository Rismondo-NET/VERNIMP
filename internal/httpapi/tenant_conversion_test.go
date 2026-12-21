package httpapi

import (
	"context"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestConsoleConversion(t *testing.T) {
	s := sessionServer(t)
	h := s.Handler()
	login := sessionRequest(h, "POST", "/api/v1/session", sessionLogin, nil, "")
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	csrf := authn.CSRFToken(cookie.Value)
	calls := 0
	s.TenantConversion = func(_ context.Context, user store.User, token, source, name string, pw vault.Secret) string {
		if token != cookie.Value || user.Username != "owner" {
			t.Fatal("unbound approver")
		}
		if name == "" {
			return "ready"
		}
		calls++
		if name != "Amber" || string(pw.Reveal()) != "fixture session password" {
			t.Fatal("wrong confirmation")
		}
		return "accepted"
	}
	if w := sessionRequest(h, "GET", conversionPath, "", cookie, ""); w.Code != 200 {
		t.Fatalf("preflight %d", w.Code)
	}
	const body = `{"name":"Amber","password":"fixture session password","acknowledged":true}`
	if w := sessionRequest(h, "POST", conversionPath, body, cookie, ""); w.Code != 403 {
		t.Fatalf("csrf %d", w.Code)
	}
	if w := sessionRequest(h, "POST", conversionPath, `{"name":"Amber","password":"fixture session password"}`, cookie, csrf); w.Code != 400 {
		t.Fatalf("acknowledgement %d", w.Code)
	}
	if calls != 0 {
		t.Fatal("started before confirmation")
	}
	if w := sessionRequest(h, "POST", conversionPath, body, cookie, csrf); w.Code != 202 || calls != 1 {
		t.Fatalf("confirmation %d calls %d", w.Code, calls)
	}
}
