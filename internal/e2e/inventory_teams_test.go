package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "teams", func(w *world, c *client) {
		policy := map[string]any{"name": "Infrastructure", "allowedNamePatterns": []string{"*.example.test"}}
		created := c.must(201, "POST", "/api/v1/teams", policy)
		team := created["id"].(string)
		c.must(200, "GET", "/api/v1/teams", nil)
		c.must(200, "GET", "/api/v1/team-access", nil)
		policy["name"] = "Infrastructure operations"
		c.must(200, "PUT", "/api/v1/teams/"+team, policy)
		c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/available-teams", map[string]any{"teamIds": []string{team}})
		for _, path := range []string{"/api/v1/certificates/" + w.certID, "/api/v1/consumers/" + w.consumerID} {
			c.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
			c.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": ""})
		}
	})
}
