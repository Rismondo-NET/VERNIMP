package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "approvals", func(w *world, c *client) {
		c.must(200, "GET", "/api/v1/approvals", nil)
		c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "force_renew", "certificateId": w.certID})
		spare := w.approve(c, map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
		c.must(200, "POST", "/api/v1/approvals/"+spare["id"].(string)+"/revoke", w.approvalRevokeBody(spare["id"].(string)))
	})
}
