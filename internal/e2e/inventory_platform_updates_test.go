package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "platform-updates", func(w *world, c *client) {
		exerciseUpdateRoutes(w.t, w, c)
	})
}
