package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/rehearsal"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestBackupStatusMaintenanceVisibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC))
	s := &Server{Clock: clk, Service: &lifecycle.Service{DB: db, Clock: clk, Engine: engine.New(db, clk, nil, nil)}}
	read := func(role string, want bool) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/backup-status", nil)
		code, result, err := s.backupStatus(&call{r: r, user: store.User{Role: role}})
		if err != nil || code != http.StatusOK {
			t.Fatalf("backup status: %d, %v", code, err)
		}
		wire, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(wire, &fields); err != nil {
			t.Fatal(err)
		}
		if (fields["maintenance"] != nil) != want || fields["lastBackup"] == nil ||
			(fields["manualBackup"] != nil) != (role == "admin") {
			t.Fatalf("incorrect status fields for %s", role)
		}
		if want {
			var m map[string]any
			if err := json.Unmarshal(fields["maintenance"], &m); err != nil || len(m) != 6 ||
				m["checkedAt"] != clk.Now().Format(time.RFC3339) || m["quarantined"] != false ||
				m["running"] != float64(0) || m["queued"] != float64(0) || m["inProcess"] != float64(0) {
				t.Fatal("missing explicit observations on idle server")
			}
			var view struct {
				Drill rehearsal.Guide `json:"recoveryDrill"`
			}
			if err := json.Unmarshal(fields["maintenance"], &view); err != nil || !reflect.DeepEqual(view.Drill, rehearsal.Instructions()) {
				t.Fatal("missing the offline command or independent evidence requirements")
			}
		}
	}
	read("viewer", false)
	read("operator", false)
	read("admin", true)
	s.Service.Engine = nil
	read("admin", false)
}
