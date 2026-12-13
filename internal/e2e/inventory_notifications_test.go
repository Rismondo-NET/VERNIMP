package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "notifications", func(w *world, c *client) {
		exerciseNotificationRoutes(w, c)
	})
}
