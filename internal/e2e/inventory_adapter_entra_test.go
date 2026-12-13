package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "adapter-entra", func(w *world, c *client) {
		exerciseEntraRoutes(w, c)
	})
}
