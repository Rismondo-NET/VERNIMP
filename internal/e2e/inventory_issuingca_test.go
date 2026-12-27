package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "issuingca", func(w *world, c *client) {
		rootCA := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Staging issuing root", "environment": "staging"}))
		c.must(200, "GET", issuingCAsPath+"/"+rootCA, nil)
		c.must(204, "POST", issuingCAsPath+"/"+rootCA+"/template-logon", map[string]any{})
		c.must(200, "GET", issuingCAsPath+"/"+rootCA+"/publications/1.crl", nil)
		c.must(202, "POST", issuingCAsPath+"/"+rootCA+"/retry-crl", nil)
		c.must(200, "POST", issuingCAsPath+"/"+rootCA+"/test-addresses", map[string]any{"generation": 1})
		c.must(200, "POST", issuingCAsPath+"/"+rootCA+"/activate", nil)
		c.must(200, "POST", issuingCAsPath+"/"+rootCA+"/renewal", map[string]any{"expectedGeneration": 1})
		exerciseIssuingRevocationRoutes(w, rootCA)
		c.must(200, "GET", issuingCAsPath+"/"+rootCA+"/change-plan", nil)
		exerciseIssuingSubordinateRoutes(w, c)
		draft := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Root preparation smoke test"}))
		c.must(200, "POST", issuingCAsPath+"/"+draft+"/prepare-activation", map[string]any{})
	})
}
