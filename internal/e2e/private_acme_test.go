package e2e_test

import "testing"

func TestPrivateACMEProfileKeepsProductionBoundary(t *testing.T) {
	// Profile creation validates a literal locally. No order or clock check is run.
	w := newWorld(t)
	const directory = "https://10.227.45.17:8443/acme/team/directory"
	w.cfg.PrivateACMEDirectories = map[string]string{directory: "10.227.45.17"}
	w.restart()
	const path = "/api/v1/ca-profiles"
	body := map[string]any{"name": "Private test directory", "directoryUrl": directory, "contactEmail": "admin@example.test"}
	w.admin().must(400, "POST", path, body)
	body["tlsRootsPem"] = w.ca.TLSRootsPEM
	w.admin().must(400, "POST", path, body)
	body["issuerRootsPem"] = w.ca.IssuerRootPEM
	body["directoryUrl"] = directory + "/"
	w.admin().must(403, "POST", path, body)
	body["directoryUrl"] = directory
	result := w.admin().must(201, "POST", path, body)
	caID := id(w, result)
	w.restart()
	p := w.caProfile(caID)
	w.expect(p, "environment", "production")
	w.expect(p, "privateDirectory", true)
}
