package e2e_test

func init() {
	registerEndpointChecks(afterSignOut, "discovery", func(w *world, _ *client) {
		exerciseDiscoveryEndpoints(w)
		exerciseCTEndpoints(w)
		exerciseDiscoveryAdoption(w)
	})
}
