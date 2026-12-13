package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "portal requests", func(w *world, admin *client) {
		viewer := w.user("viewer")
		team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
			"name": "Portal reviewers", "allowedNamePatterns": []string{"*.lab.example.test"},
			"caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID},
			"memberSources": []map[string]any{{"source": "local", "principal": w.userID("viewer-user"), "access": "read"}},
		}))
		requestID, _ := submitPublicCSR(w, viewer, team)
		path := "/api/v1/requests/" + requestID
		viewer.must(200, "GET", "/api/v1/requests/options", nil)
		viewer.must(200, "GET", "/api/v1/requests", nil)
		viewer.must(200, "GET", path, nil)
		admin.must(200, "POST", path+"/approve", nil)
		w.drive()
		viewer.must(200, "GET", path+"/certificate-chain", nil)
		other, _ := submitPublicCSR(w, viewer, team)
		admin.must(200, "POST", "/api/v1/requests/"+other+"/reject", map[string]any{"reason": "This request duplicates the issued certificate."})
	})
}
