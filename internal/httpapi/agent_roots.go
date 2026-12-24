package httpapi

import (
	"net"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// agentCA is the root that agents set up from here trust: the tenant's own, or
// the installation's when there are no tenants. It may be nil.
func (s *Server) agentCA() InternalCA {
	if s.CellID == "" {
		return s.InternalCA
	}
	if s.Service == nil || s.Service.Workers == nil {
		return nil
	}
	if root := s.Service.Workers.RootCA(); root != nil {
		return root
	}
	return nil
}

// mayTrustInstallation: the route is public, so a session is read here.
func (s *Server) mayTrustInstallation(c *call) bool {
	if s.SessionCell == nil {
		return true
	}
	cookie, err := c.r.Cookie(CookieName)
	if err != nil {
		return false
	}
	_, session, err := s.Auth.AuthenticateSession(c.r.Context(), cookie.Value)
	return err == nil && session.PlatformAdmin
}

// peer reads from another tenant than the request's own, unless
// it is not open now.
func (s *Server) peer(c *call, id string, read func(*Server)) {
	if s.PeerCell == nil {
		return
	}
	cell, leave, err := s.PeerCell(c.r.Context(), id)
	if err != nil || cell == nil {
		return
	}
	defer leave()
	read(cell)
}

// addAgentRoots adds how many agents use the root of their tenant. A tenant
// that is not open, or cannot be read, has no line; the list still answers.
func (s *Server) addAgentRoots(c *call, tenants []tenantView) {
	for i := range tenants {
		s.peer(c, tenants[i].ID, func(cell *Server) {
			if cell.Service == nil || cell.Service.Workers == nil {
				return
			}
			if counts, err := cell.Service.Workers.AgentRootCounts(c.r.Context()); err == nil {
				tenants[i].Agents = &counts
			}
		})
	}
}

// consoleOwnCA is the console's name while several tenants open it with a
// certificate of the installation's own CA, which their computers do not trust.
func (s *Server) consoleOwnCA(c *call, rows []store.Tenant) string {
	open, first := 0, ""
	for _, row := range rows {
		if row.State != "deleted" {
			open++
		}
		if row.Default {
			first = row.ID
		}
	}
	if open < 2 {
		return ""
	}
	var names []ConsoleName
	s.peer(c, first, func(cell *Server) {
		if cell.ConsoleNames != nil {
			names = cell.ConsoleNames(c.r.Context())
		}
	})
	name := c.r.Host
	if u, err := url.Parse(s.PublicURL); err == nil && u.Host != "" {
		name = u.Host
	}
	if host, _, err := net.SplitHostPort(name); err == nil {
		name = host
	}
	for _, n := range names {
		if strings.EqualFold(n.Name, name) && n.Certificate == NameInternalCA {
			return n.Name
		}
	}
	return ""
}
