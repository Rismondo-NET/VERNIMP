package e2e_test

const metricsTokenPath = "/api/v1/settings/metrics-token"

func init() {
	registerEndpointChecks(beforeSignOut, "monitoring", func(w *world, _ *client) {
		admin, scraper := w.admin(), w.newClient()
		admin.must(200, "GET", "/api/v1/settings/monitoring", nil)
		admin.must(200, "PUT", "/api/v1/settings/metrics", map[string]any{"includeCertificateNames": false})
		admin.must(200, "PUT", "/api/v1/settings/heartbeat", map[string]any{
			"enabled": false, "intervalMinutes": 5, "failureSuffix": "/fail",
			"privateAddresses": []string{"192.168.241.8"},
			"url":              "https://monitor.example.test/ping",
		})
		scraper.must(404, "GET", "/metrics", nil)
		result := admin.must(201, "POST", metricsTokenPath, nil)
		token, ok := result["token"].(string)
		if !ok || token == "" {
			w.t.Fatal("no metrics bearer token returned")
		}
		scraper.must(401, "GET", "/metrics", nil)
		if code, _ := scraper.do("GET", "/metrics", nil, map[string]string{"Authorization": "Bearer " + token}); code != 200 {
			w.t.Fatalf("metrics bearer scrape returned %d", code)
		}
		admin.must(204, "DELETE", metricsTokenPath, nil)
		scraper.must(404, "GET", "/metrics", nil)
	})
}
