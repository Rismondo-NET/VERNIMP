package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "configuration", func(w *world, c *client) {
		c.must(200, "GET", "/api/v1/dns-providers", nil)
		c.must(200, "GET", "/api/v1/ca-catalogue", nil)
		spareCA := id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("spare ca", map[string]any{"catalogueId": "other"})))
		c.must(204, "PUT", "/api/v1/ca-profiles/"+spareCA, w.acmeEditBody(spareCA))
		c.must(200, "POST", "/api/v1/ca-profiles/"+spareCA+"/test", nil)
		templates := "/api/v1/ca-profiles/" + spareCA + "/templates"
		c.must(200, "GET", templates, nil)
		policy := map[string]any{"name": "Lab template", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}, "acmeProfile": "default"}
		tpl := id(w, c.must(201, "POST", templates, policy))
		policy["expectedVersionId"] = c.must(200, "GET", templates+"/"+tpl, nil)["versionId"]
		c.must(200, "PUT", templates+"/"+tpl, policy)
		c.must(204, "DELETE", templates+"/"+tpl, nil)
		c.must(204, "POST", "/api/v1/ca-profiles/"+w.caID+"/template-assignments", map[string]any{
			"certificateIds": []string{w.certID}, "templateId": "default",
		})
		c.must(204, "PUT", "/api/v1/ca-profiles/"+spareCA+"/eab", map[string]any{"eabKid": "spare-kid", "eabHmacKey": newEABKey(w.t)})
		c.must(204, "DELETE", "/api/v1/ca-profiles/"+spareCA, map[string]any{"confirmName": "spare ca"})
		spareDNS := "/api/v1/dns-profiles/" + w.labDNS("spare dns", "old.example.test")
		c.must(204, "PUT", spareDNS+"/zones", map[string]any{"expectedZones": []string{"old.example.test"}, "zones": []string{"new.example.test"}})
		c.must(204, "DELETE", spareDNS, map[string]any{"confirmName": "spare dns"})
		const issuance = "/api/v1/settings/issuance"
		view := c.must(200, "GET", issuance, nil)
		selection := view["current"].(map[string]any)
		selection["revision"], selection["grantWarningDays"] = view["revision"], 21
		c.must(204, "PUT", issuance, selection)
		c.must(200, "POST", "/api/v1/dns-profiles/"+w.dnsID+"/test", map[string]any{})
		plan := c.must(200, "GET", "/api/v1/certificates/"+w.certID+"/dns-plan", nil)
		if plan["problem"] != "" || len(objects(plan["domains"])) != 1 {
			w.t.Errorf("dns plan: %v", plan)
		}
		c.must(200, "POST", "/api/v1/dns-plan", map[string]any{"names": []string{"draft.example.test"}, "dnsProfileIds": []string{w.dnsID}})
		pins := c.must(200, "GET", "/api/v1/connection-profiles/"+w.connID+"/pins", nil)
		c.must(200, "PUT", "/api/v1/connection-profiles/"+w.connID+"/pins", map[string]any{"pins": pins["pins"]})
	})
}
