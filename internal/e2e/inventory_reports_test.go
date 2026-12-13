package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "reports", func(w *world, c *client) {
		c.must(200, "GET", "/api/v1/reports/certificates?format=json", nil)
		c.must(200, "GET", "/api/v1/reports/expiry.ics", nil)
		c.must(200, "GET", "/api/v1/reports/audit?format=jsonl", nil)
	})
}
