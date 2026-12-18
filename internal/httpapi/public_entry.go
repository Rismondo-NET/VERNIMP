package httpapi

import (
	"crypto/sha256"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
)

func (s *Server) serveEnrollment(w http.ResponseWriter, r *http.Request) {
	if s.SessionCell == nil {
		s.Enrollment.ServeHTTP(w, r)
		return
	}
	profile, _, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/acme/"), "/")
	if !ok || profile == "" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		acmeserver.Missing(w)
		return
	}
	cell := s.entryCell(r.Context(), "acme_profile", sha256.Sum256([]byte(profile)))
	if cell == nil || cell.Enrollment == nil {
		acmeserver.Missing(w)
		return
	}
	cell.Enrollment.ServeHTTP(w, r)
}
