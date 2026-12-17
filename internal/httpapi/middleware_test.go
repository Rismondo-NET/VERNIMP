package httpapi

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
)

func TestRefusalAuditLogDetail(t *testing.T) {
	for _, mode := range []string{"combined", "platform", "cell"} {
		t.Run(mode, func(t *testing.T) {
			s := sessionServer(t)
			s.Service.Approvals = &approval.Service{Audit: s.Audit}
			sessionOK(t, s.Service.DB.Close()) // Both refusal audits must fail.
			var logs bytes.Buffer
			s.Log = logging.New(&logs, slog.LevelError)
			switch mode {
			case "platform":
				s.SessionCell = func(context.Context, string) *Server { return nil }
			case "cell":
				s.CellID = "fixture"
			}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/fixture", nil)
			s.fail(&call{w: w, r: r}, &approval.RequiredError{Need: approval.Need{Message: "approval required"}})
			if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "database is closed") {
				t.Fatal("expected a refusal without the audit failure")
			}
			got := logs.String()
			for _, msg := range []string{"audit of a refused production action failed", "audit of a denied request failed"} {
				if !strings.Contains(got, msg) {
					t.Errorf("missing log message %q", msg)
				}
			}
			if mode == "combined" {
				if strings.Count(got, `"error":"sql: database is closed"`) != 2 {
					t.Error("expected both audit failures to include the database error")
				}
			} else if strings.Contains(got, `"error":`) || strings.Contains(got, "database is closed") {
				t.Error("split log exposed audit failure detail")
			}
		})
	}
}
