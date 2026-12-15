package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestBackupStatusReportsHookAvailability(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "backup.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &Server{Service: &lifecycle.Service{DB: db}}
	probe := externalBackupHookAvailable
	t.Cleanup(func() { externalBackupHookAvailable = probe })
	for _, present := range []bool{false, true} {
		externalBackupHookAvailable = func() bool { return present }
		req := httptest.NewRequest(http.MethodGet, "/api/v1/backup/status", nil).WithContext(t.Context())
		code, response, err := s.backupStatus(&call{r: req})
		if err != nil || code != http.StatusOK {
			t.Fatalf("backup status: %d, %v", code, err)
		}
		wire, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			HookAvailable *bool `json:"hookAvailable"`
		}
		if err := json.Unmarshal(wire, &payload); err != nil || payload.HookAvailable == nil || *payload.HookAvailable != present {
			t.Fatalf("hook present %t, response %s, error %v", present, wire, err)
		}
	}
}
