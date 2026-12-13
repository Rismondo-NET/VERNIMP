package e2e_test

func init() {
	registerEndpointChecks(beforeSignOut, "sign-in", func(w *world, c *client) {
		exerciseSignInRoutes(w, c)
	})
}
