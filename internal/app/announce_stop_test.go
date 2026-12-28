package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
)

func TestAWaitingRequestLearnsThatItsServerStops(t *testing.T) {
	t.Parallel()
	arrived := make(chan bool, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- serverstop.Stopping(r.Context())
		for !serverstop.Stopping(r.Context()) {
			if clock.Real().Sleep(r.Context(), 5*time.Millisecond) != nil {
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	announceStop(srv.Config)
	srv.Start()
	defer srv.Close()
	status := make(chan int, 1)
	go func() {
		r, err := srv.Client().Get(srv.URL)
		if err != nil {
			status <- 0
			return
		}
		r.Body.Close()
		status <- r.StatusCode
	}()
	if <-arrived {
		t.Fatal("the server stops before its shutdown")
	}
	stop, cancel := clock.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := srv.Config.Shutdown(stop); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != http.StatusNoContent {
		t.Fatalf("the waiting request got %d", got)
	}
}
