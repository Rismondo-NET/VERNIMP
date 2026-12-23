package app

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A replacement claims the new device for the tenant and keeps the claim of the
// recorded one. A device of another tenant is refused without naming it.
func TestTenantReplacesOnlyItsOwnDevice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := newCrashSite(t)
	old, taken, free := fortiosdouble.Start(t), fortiosdouble.Start(t), fortiosdouble.Start(t)
	c.opt.Adapters = adapters.NewRegistry(hostagent.New(), fortios.New())
	c.cfg.LabNetworks = []string{"127.0.0.0/8"}
	a, err := c.open(t)
	splitCheck(t, err)
	t.Cleanup(func() { splitCheck(t, a.release()) })
	secret := vault.SecretString(c.password)
	defer secret.Zero()
	session, err := a.Auth.Login(ctx, "admin", secret, "tenant-replace")
	splitCheck(t, err)
	if session.ActiveTenantID != c.original {
		session, err = a.Auth.SwitchTenant(ctx, session.Token, session.ActiveTenantID, c.original)
		splitCheck(t, err)
	}
	own := tenantCaller(t, a, session)
	claim := func(tenant string, d *fortiosdouble.Double) error {
		return store.ClaimDevice(ctx, a.Platform.DB, a.Platform.Vault, tenant, fortios.Type, d.Serial(), a.Service.Clock.Now())
	}
	splitCheck(t, claim(c.added, taken))

	conn := own(201, "POST", "connection-profiles", map[string]any{"name": "Branch firewall", "adapter": fortios.Type, "host": old.Host, "port": old.Port, "environment": "lab",
		"pins": []string{old.FactoryPin()}, "token": old.Token, "allowLoopback": true})["id"].(string)
	own(204, "POST", "connection-profiles/"+conn+"/test-connection", nil)
	stored := func() string {
		p, err := store.GetConnectionProfile(ctx, c.tenant(t, a, c.original).DB.SQL(), conn)
		splitCheck(t, err)
		return p.DeviceIdentity
	}
	replace := func(want int, d *fortiosdouble.Double) map[string]any {
		t.Helper()
		path := "connection-profiles/" + conn + "/replacement"
		body := map[string]any{"host": d.Host, "port": d.Port, "pins": []string{d.FactoryPin()}, "token": d.Token}
		shown := own(200, "POST", path, body)
		need := own(200, "POST", "approvals/preview", map[string]any{"action": "device_replace", "connectionProfileId": conn, "device": shown["device"], "deviceKey": shown["key"]})
		own(201, "POST", "approvals", map[string]any{"kind": "single_use", "action": "device_replace", "objects": need["named"], "password": c.password})
		body["device"], body["key"], body["recorded"], body["recordedAddress"] = shown["device"], shown["key"], shown["recorded"], shown["recordedAddress"]
		return own(want, "POST", path, body)
	}
	refused, _ := replace(409, taken)["error"].(string)
	if !strings.Contains(refused, "another tenant") || strings.Contains(refused, c.added) || stored() != fortios.Type+":"+old.Serial() {
		t.Fatalf("device of another tenant: %q, recorded %s", refused, stored())
	}
	replace(200, free)
	if stored() != fortios.Type+":"+free.Serial() {
		t.Fatal("the new device was not recorded")
	}
	for name, d := range map[string]*fortiosdouble.Double{"recorded": old, "new": free} {
		if claim(c.added, d) == nil {
			t.Errorf("another tenant could claim the %s device", name)
		}
	}
}
