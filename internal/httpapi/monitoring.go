package httpapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
)

func (s *Server) monitoringStatus(c *call) (int, any, error) {
	status, err := s.as(c).MonitoringStatus(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(status)
}

func (s *Server) setMetricsSettings(c *call) (int, any, error) {
	var in struct {
		IncludeNames *bool `json:"includeCertificateNames"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.IncludeNames == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetMetricsCertificateNames(c.r.Context(), *in.IncludeNames); err != nil {
		return failed(err)
	}
	return s.monitoringStatus(c)
}

// RefuseMetrics applies the console's anonymous budget to failed bearer
// authentication and records the denial without the request headers.
func (s *Server) RefuseMetrics(w http.ResponseWriter, r *http.Request) {
	_, anonymous := s.limiters()
	if ok, wait := anonymous.Allow(ratelimit.SourceKey(source(r))); !ok {
		w.Header().Del("WWW-Authenticate")
		s.tooMany(w, r, wait)
		return
	}
	s.deny(w, r, "anonymous", http.StatusUnauthorized, "valid metrics bearer token required")
}

func (s *Server) setHeartbeat(c *call) (int, any, error) {
	var in struct {
		heartbeat.Settings
		URL secretField `json:"url"`
	}
	defer in.URL.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetHeartbeat(c.r.Context(), in.Settings, in.URL.value); err != nil {
		return failed(err)
	}
	return s.monitoringStatus(c)
}

func (s *Server) rotateMetricsToken(c *call) (int, any, error) {
	secret, err := s.as(c).RotateMetricsToken(c.r.Context())
	if err != nil {
		return failed(err)
	}
	defer secret.Zero()
	// The creation response is the only place that presents the token.
	return http.StatusCreated, map[string]string{"token": string(secret.Reveal())}, nil
}

func (s *Server) revokeMetricsToken(c *call) (int, any, error) {
	if err := s.as(c).RevokeMetricsToken(c.r.Context()); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if s.MetricsScrape == nil {
		http.NotFound(w, r)
		return
	}
	s.MetricsScrape.ServeHTTP(w, r)
}

// Healthy checks the same readiness data as the console's health route.
func (s *Server) Healthy(ctx context.Context) bool {
	code, _, err := s.health(&call{r: new(http.Request).WithContext(ctx)})
	return code == http.StatusOK && err == nil
}
