package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
)

func TestRenewalConfirmationRestrictedToStandingGrants(t *testing.T) {
	for _, directory := range []bool{false, true} {
		account := "local"
		if directory {
			account = "ldap"
		}
		t.Run(account, func(t *testing.T) {
			w := productionWorld(t, options{noBinding: true})
			const path = "/api/v1/session"
			login := map[string]any{"username": "admin", "password": adminPassword, "renewalConfirm": true}
			var d *ldapdouble.Server
			if directory {
				d, _ = setUpLDAP(w, w.admin())
				login = map[string]any{"source": "ldap", "username": ldapdouble.Login, "password": ldapdouble.Password, "renewalConfirm": true}
			}
			c := w.newClient()
			out := c.must(200, "POST", path, login)
			c.csrf, _ = out["csrfToken"].(string)
			var binds int32
			if directory {
				binds = d.Binds.Load()
			}
			w.clk.Advance(12 * time.Minute)
			wantChoices(t, c, out, false, !directory, false)
			// A choice for ongoing approvals never enables an immediate CA order.
			c.must(403, "POST", approvals, map[string]any{"kind": "single_use", "action": "issue",
				"objects": []map[string]string{{"type": "certificate", "id": w.certID}}, "confirmWithSession": true})
			body := map[string]any{"kind": "standing", "scopeHash": w.standingScopeHash(c, w.certID),
				"certificateId": w.certID, "actions": []string{"renew"}, "expiresInMinutes": 60, "reason": "test"}
			confirm := with(body, "confirmWithSession", true)
			w.admin().must(403, "POST", approvals, confirm)
			c.must(400, "POST", approvals, body)
			c.must(400, "POST", approvals, with(confirm, "password", adminPassword))
			c.must(400, "POST", approvals, with(confirm, "reauthId", "conflict"))
			csrf := c.csrf
			c.csrf = ""
			c.must(403, "POST", approvals, confirm)
			c.csrf = csrf
			method := "session_login"
			if directory {
				method = "ldap"
				c.must(403, "POST", approvals, confirm)
				confirm = with(body, "password", ldapdouble.Password)
			}
			grant := c.must(201, "POST", approvals, confirm)
			if w.count(`SELECT count(*) FROM audit_log WHERE action='approval.created' AND object_id=?
				AND json_extract(detail,'$.authentication')=? AND json_extract(detail,'$.authentication_reused')=?`, id(w, grant), method, !directory) != 1 {
				t.Fatal("missing confirmation audit evidence")
			}
			if c.must(200, "GET", path, nil)["recentConfirmation"] != nil {
				t.Fatal("standing grant opened a general confirmation window")
			}
			c.must(400, "POST", approvals+"/"+id(w, grant)+"/confirm",
				map[string]any{"removeEndDate": true, "confirmWithSession": true})
			c.must(409, "POST", approvals, confirm) // the original scope preview is stale
			confirm["scopeHash"] = w.standingScopeHash(c, w.certID)
			c.must(201, "POST", approvals, confirm)
			confirm["scopeHash"] = w.standingScopeHash(c, w.certID)
			if directory {
				if d.Binds.Load() <= binds {
					t.Error("standing approval missed the fresh LDAP bind")
				}
				w.clk.Advance(time.Hour)
				c.must(401, "POST", approvals, confirm)
			} else {
				for _, role := range []string{"operator", "admin"} {
					w.exec("UPDATE users SET role=? WHERE id=?", role, w.userID("admin"))
				}
				if c.must(200, "GET", path, nil)["renewalConfirm"] == true {
					t.Fatal("regaining the administrator role restored the previous sign-in choice")
				}
				c.must(403, "POST", approvals, confirm)
				c.must(204, "DELETE", path, nil)
				c.signIn("admin", adminPassword)
				c.must(403, "POST", approvals, confirm)
			}
		})
	}
}

func TestLDAPRemovedGroupCannotCreateStandingApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	d, _ := setUpLDAP(w, w.admin())
	c, out := choiceLogin(w, true, map[string]any{"renewalConfirm": true})
	wantChoices(t, c, out, false, false, false)
	body := map[string]any{"kind": "standing", "scopeHash": w.standingScopeHash(c, w.certID),
		"certificateId": w.certID, "actions": []string{"renew"}, "expiresInMinutes": 60}
	before := w.count("SELECT count(*) FROM approvals")
	d.Mapped.Store(false)
	c.must(403, "POST", approvals, with(body, "confirmWithSession", true))
	binds := d.Binds.Load()
	c.must(403, "POST", approvals, with(body, "password", ldapdouble.Password))
	if d.Binds.Load() <= binds || w.count("SELECT count(*) FROM approvals") != before {
		t.Fatal("removed LDAP membership was not checked or created an approval")
	}
	c.must(401, "GET", sessionPath, nil)
}
