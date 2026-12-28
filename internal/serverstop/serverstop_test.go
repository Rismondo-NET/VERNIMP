package serverstop_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
)

func TestEveryReasonEndsTheRequest(t *testing.T) {
	t.Parallel()
	if serverstop.Stopping(t.Context()) {
		t.Fatal("a context without a reason ends")
	}
	var server, tenant bool
	ctx := serverstop.With(serverstop.With(t.Context(), func() bool { return server }), func() bool { return tenant })
	for range 4 {
		if got := serverstop.Stopping(ctx); got != (server || tenant) {
			t.Fatalf("server %v, tenant %v: %v", server, tenant, got)
		}
		if server = !server; !server {
			tenant = !tenant
		}
	}
}
