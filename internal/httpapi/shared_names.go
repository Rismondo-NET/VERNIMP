package httpapi

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SharedNames is what the tenants share under the names of this server: the
// certificates of the console, and the names that the validation listeners
// answer for. Only platform administrators see and change it.
type SharedNames interface {
	// Console is what a pairing with the console needs: its names and the
	// listener that is checked after a delivery, if there is one.
	Console(ctx context.Context) ([]ConsoleName, *deploy.ConsoleTLSEndpoint)
	ConsoleCertificates(ctx context.Context) ([]ConsoleCertificate, error)
	ListenerNames(ctx context.Context) ([]ListenerName, error)
	DecideName(ctx context.Context, actor string, d NameDecision) error
	// DecidePlace keeps or ends the permit of another place that receives the
	// keys of a console certificate.
	DecidePlace(ctx context.Context, actor, binding string, keep bool) error
}

// ConsoleCertificate is a certificate that the console may present for a name,
// who allowed it, and where else its keys go.
type ConsoleCertificate struct {
	Name, Certificate, By string
	At                    time.Time
	Places                []ConsolePlace
}

// ConsolePlace is another place with the certificate of the console.
type ConsolePlace struct {
	Binding string `json:"bindingId"`
	Name    string `json:"name"`
	// TakenOver: it had the certificate before the update that introduced
	// permits, and nobody has looked at it since.
	TakenOver bool `json:"takenOver"`
}

// ListenerName is a name, or a domain with all names below it. Claims says who
// else has it now: console or tenant:<id>. Domain is the registrable domain of
// a waiting name.
type ListenerName struct {
	Tenant, Name, State, DecidedBy, Domain string
	Subdomains                             bool
	Claims                                 []string
	Changed                                time.Time
}

// The decisions about a name.
const (
	NameAllow  = "allow"
	NameRefuse = "refuse"
	NameRemove = "remove"
)

// NameDecision is the choice of a platform administrator. State and Claims are
// what they saw. A permission is refused if somebody else has the name by now.
type NameDecision struct {
	Tenant     string   `json:"tenant"`
	Name       string   `json:"name"`
	Subdomains bool     `json:"subdomains"`
	State      string   `json:"state"`
	Claims     []string `json:"claims"`
	Decision   string   `json:"decision"`
}

type consoleCertificateView struct {
	Name        string         `json:"name"`
	Certificate string         `json:"certificate"`
	PermittedBy string         `json:"permittedBy"`
	PermittedAt *string        `json:"permittedAt"`
	Places      []ConsolePlace `json:"places"`
}

type claimView struct {
	ID     string `json:"id"`
	Tenant string `json:"tenant,omitempty"`
}

type listenerNameView struct {
	Tenant     string      `json:"tenant"`
	Name       string      `json:"name"`
	Subdomains bool        `json:"subdomains"`
	State      string      `json:"state"`
	Claims     []claimView `json:"claims"`
	Domain     string      `json:"domain,omitempty"`
	DecidedBy  string      `json:"decidedBy"`
	TakenOver  bool        `json:"takenOver"`
	ChangedAt  *string     `json:"changedAt"`
}

// takenOver is who decided about what existed before the update.
const takenOver = "system:upgrade"

// decider names an account, or the part of the server that decided.
func (s *Server) decider(c *call, id string) (string, error) {
	if id == takenOver {
		return "In use before the update", nil
	}
	if strings.HasPrefix(id, "system") {
		return "", nil
	}
	u, err := store.GetUser(c.r.Context(), s.db(), id)
	if errors.Is(err, store.ErrNotFound) {
		return "Unknown account", nil
	}
	return u.Username, err
}

func (s *Server) sharedNames(c *call) (int, any, error) {
	type tenantView struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	view := struct {
		Tenant       string                     `json:"tenant"` // the one that uses the names of this server
		Tenants      []tenantView               `json:"tenants"`
		ConsoleNames []ConsoleName              `json:"consoleNames"`
		TLSEndpoint  *deploy.ConsoleTLSEndpoint `json:"tlsEndpoint,omitempty"`
		Certificates []consoleCertificateView   `json:"consoleCertificates"`
		Names        []listenerNameView         `json:"listenerNames"`
	}{Tenants: []tenantView{}, ConsoleNames: []ConsoleName{}, Certificates: []consoleCertificateView{}, Names: []listenerNameView{}}
	tenants, err := store.ListTenants(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	names := map[string]string{}
	for _, t := range tenants {
		if t.State == "deleted" {
			continue
		}
		view.Tenants, names["tenant:"+t.ID] = append(view.Tenants, tenantView{t.ID, t.Name}), t.Name
		if t.Default {
			view.Tenant = t.ID
		}
	}
	if s.SharedNames == nil {
		return ok(view)
	}
	console, endpoint := s.SharedNames.Console(c.r.Context())
	view.ConsoleNames, view.TLSEndpoint = append(view.ConsoleNames, console...), endpoint
	certificates, err := s.SharedNames.ConsoleCertificates(c.r.Context())
	if err != nil {
		return failed(err)
	}
	for _, p := range certificates {
		by, err := s.decider(c, p.By)
		if err != nil {
			return failed(err)
		}
		view.Certificates = append(view.Certificates, consoleCertificateView{p.Name, p.Certificate, by, stamp(p.At), p.Places})
	}
	rows, err := s.SharedNames.ListenerNames(c.r.Context())
	if err != nil {
		return failed(err)
	}
	for _, n := range rows {
		by, err := s.decider(c, n.DecidedBy)
		if err != nil {
			return failed(err)
		}
		claims := []claimView{}
		for _, id := range n.Claims {
			claims = append(claims, claimView{id, names[id]})
		}
		view.Names = append(view.Names, listenerNameView{n.Tenant, n.Name, n.Subdomains, n.State, claims, n.Domain, by, n.DecidedBy == takenOver, stamp(n.Changed)})
	}
	return ok(view)
}

func (s *Server) decideSharedName(c *call) (int, any, error) {
	var in NameDecision
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if s.SharedNames == nil {
		return failed(store.ErrNotFound)
	}
	if err := s.SharedNames.DecideName(c.r.Context(), c.user.ID, in); err != nil {
		return failed(err)
	}
	return s.sharedNames(c)
}

func (s *Server) decideConsolePlace(c *call) (int, any, error) {
	var in struct {
		Keep *bool `json:"keep"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Keep == nil {
		return failed(errBadRequest)
	}
	if s.SharedNames == nil {
		return failed(store.ErrNotFound)
	}
	if err := s.SharedNames.DecidePlace(c.r.Context(), c.user.ID, c.r.PathValue("bindingId"), *in.Keep); err != nil {
		return failed(err)
	}
	return s.sharedNames(c)
}
