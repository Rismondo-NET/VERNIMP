package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "backup", func(w *world, c *client) {
		status := c.must(200, "GET", "/api/v1/backup-status", nil)
		c.must(201, "POST", "/api/v1/backups", map[string]any{"revision": status["manualBackup"].(map[string]any)["revision"]})
		c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	})
}
