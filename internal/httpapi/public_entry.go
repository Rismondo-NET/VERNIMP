package httpapi

import (
	"crypto/sha256"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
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

// SCEPFor returns the server that owns the SCEP or EST profile in the address, or nil.
// Whether the profile exists and is in service is decided there.
func (s *Server) SCEPFor(r *http.Request) *scep.Server {
	if s.SessionCell == nil {
		if s.CellID != "" {
			return nil
		}
		return s.SCEP
	}
	profile, ok := scep.SplitPath(r.URL)
	if !ok {
		profile, _, ok = scep.SplitESTPath(r.URL)
	}
	if !ok {
		return nil
	}
	cell := s.entryCell(r.Context(), "scep_profile", sha256.Sum256([]byte(profile)))
	if cell == nil {
		return nil
	}
	return cell.SCEP
}

func (s *Server) serveSCEP(w http.ResponseWriter, r *http.Request) {
	server := s.SCEPFor(r)
	if server == nil {
		scep.Missing(w)
		return
	}
	server.ServeHTTP(w, r)
}

// serveCAFiles writes the answer of the plain listener for the same public file.
func (s *Server) serveCAFiles(w http.ResponseWriter, r *http.Request) {
	resp := s.CAFiles(r)
	defer resp.Body.Close()
	maps.Copy(w.Header(), resp.Header)
	w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
