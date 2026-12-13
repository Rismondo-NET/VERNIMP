package e2e_test

func init() {
	registerEndpointChecks(afterSignOut, "worker", func(w *world, _ *client) {
		exerciseWorkerAdminRoutes(w.t, w)
	})
}
