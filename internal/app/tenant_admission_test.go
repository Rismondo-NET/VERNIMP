package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
)

// An agent of an AD CS CA waits at the server nearly all the time. A checkpoint
// or restore of its tenant must not depend on the moment between two polls, and
// a request that works is still not interrupted.
func TestAClosingTenantEndsTheRequestsThatOnlyWait(t *testing.T) {
	t.Parallel()
	for _, waits := range []bool{true, false} {
		var gate tenantAdmission
		r, finish := withTenantRequest(httptest.NewRequest(http.MethodPost, "/worker/v1/poll", nil))
		if serverstop.Stopping(r.Context()) || !r.Context().Value(splitRequestKey{}).(*tenantRequest).bind(&gate) || serverstop.Stopping(r.Context()) {
			t.Fatal("the request ends before its tenant closes")
		}
		done, release := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			defer finish()
			for waits && !serverstop.Stopping(r.Context()) {
				_ = clock.Real().Sleep(r.Context(), 5*time.Millisecond)
			}
			if !waits {
				<-release
			}
		}()
		if closed := gate.closeWaited(t.Context()); closed != waits || gate.open() == closed {
			t.Fatalf("waits %v: closed %v, open %v", waits, closed, gate.open())
		}
		close(release)
		<-done
		if waits && gate.closeWaited(t.Context()) {
			t.Fatal("a closed tenant was closed again")
		}
	}
}
