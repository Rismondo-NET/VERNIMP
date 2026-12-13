package e2e_test

func init() {
	registerEndpointChecks(afterSignOut, "mcp", func(w *world, _ *client) {
		exerciseMCPEndpoints(w.t, w)
	})
}
