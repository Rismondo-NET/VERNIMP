package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "reports", func(w *world, c *client) {
		c.must(200, "GET", "/api/v1/reports/certificates?format=json", nil)
		c.must(200, "GET", "/api/v1/reports/expiry.ics", nil)
		c.must(200, "GET", "/api/v1/reports/audit?format=jsonl", nil)
		c.must(200, "PUT", "/api/v1/customer-reports/provider", map[string]any{"revision": 0, "name": "Example Services"})
		body := map[string]any{"customer": "Example Customer", "scope": "all", "language": "en", "timeZone": "UTC"}
		report := c.must(201, "POST", "/api/v1/customer-reports", body)
		path := "/api/v1/customer-reports/" + report["id"].(string)
		body["revision"] = 1
		c.must(200, "PUT", path, body)
		c.must(200, "GET", "/api/v1/customer-reports", nil)
		c.must(200, "GET", path+"/document?format=csv&period="+w.clk.Now().UTC().Format("2006-01"), nil)
		// The address is refused before a connection. The route still answers with the steps.
		channel := id(w, c.must(201, "POST", channelPath, map[string]any{"name": "Report mail", "kind": "smtp",
			"settings": map[string]any{"host": "127.0.0.1", "port": 1, "tls_mode": "starttls", "from": "reports@example.test", "to": []string{"ops@example.test"}}}))
		c.must(200, "POST", path+"/test", map[string]any{"channelId": channel, "recipient": "me@example.test", "frequency": "monthly"})
		c.must(204, "DELETE", path, nil)
	})
}
