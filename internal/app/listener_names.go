package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The public validation listeners (HTTP-01, TLS-ALPN-01) answer for the first
// tenant only. The address they listen on is shared: a name that leads to this
// server can be the console's or another tenant's, and an answer would let the
// first tenant obtain a public certificate for it. So a platform administrator
// allows each name, or a domain with every name below it. A name without a
// decision waits, and the job that needs it waits too.
//
// The question is asked at every use. A permission does not cover a name that
// belongs to the console or to a domain of another tenant by now, unless it was
// given knowing that. The tenant learns only that a platform administrator
// decides, never whose the name is.

// ConditionListenerNames is the alert about names that wait for a decision.
const ConditionListenerNames = "listener_names_waiting"

const (
	listenerNamesObject = "listener_names"
	// maxWaitingNames bounds the list. A name beyond it is asked for again by
	// the job that waits.
	maxWaitingNames = 200
	// nameWait is how soon a waiting job sees the decision.
	nameWait = time.Minute

	consoleClaim = "console"
	tenantClaim  = "tenant:"
)

func (s *sharedConsole) listenerName(ctx context.Context, name string) error {
	if s == nil {
		return remote.Errorf(remote.Terminal, "the validation listeners are not ready")
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	rows, err := store.ListListenerNames(ctx, s.platform())
	if err != nil {
		return err
	}
	switch s.root.nameState(rows, s.tenant, name) {
	case store.ListenerNameAllowed:
		return nil
	case store.ListenerNameRefused:
		return remote.Errorf(remote.Terminal, "a platform administrator refused this name for the validation listeners of this server; a DNS provider needs no permission")
	}
	if own := ownName(rows, s.tenant, name); own == nil || own.State != store.ListenerNameWaiting {
		if err := s.askForName(ctx, name); err != nil {
			return err
		}
	}
	return &engine.Wait{After: nameWait, Free: true, Reason: "a platform administrator has to allow this name for the validation listeners of this server. Everything continues by itself after that. A DNS provider needs no permission"}
}

// nameState decides about one name of a tenant.
func (a *App) nameState(rows []store.ListenerName, tenant, name string) string {
	own, claims := ownName(rows, tenant, name), a.claims(rows, tenant, name, false)
	switch {
	case own != nil && own.State == store.ListenerNameRefused:
		return own.State
	case own != nil && own.State == store.ListenerNameAllowed && within(claims, own.Claims):
		return own.State
	case len(claims) == 0 && slices.ContainsFunc(rows, func(r store.ListenerName) bool {
		return r.TenantID == tenant && r.Subdomains && below(name, r.Name)
	}):
		return store.ListenerNameAllowed
	}
	return store.ListenerNameWaiting
}

func ownName(rows []store.ListenerName, tenant, name string) *store.ListenerName {
	if i := slices.IndexFunc(rows, func(r store.ListenerName) bool { return r.TenantID == tenant && r.Name == name && !r.Subdomains }); i >= 0 {
		return &rows[i]
	}
	return nil
}

// claims says who else has a name, or a part of a domain: the console, or a
// tenant with a permission of its own. A domain never covers a name of the
// console, so that is no question for it.
func (a *App) claims(rows []store.ListenerName, tenant, name string, subdomains bool) []string {
	var out []string
	if !subdomains && a.consoleHost(name) {
		out = append(out, consoleClaim)
	}
	for _, r := range rows {
		if r.TenantID == tenant || r.State != store.ListenerNameAllowed || slices.Contains(out, tenantClaim+r.TenantID) {
			continue
		}
		if r.Name == name || r.Subdomains && below(name, r.Name) || subdomains && below(r.Name, name) {
			out = append(out, tenantClaim+r.TenantID)
		}
	}
	return out
}

func below(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

func within(claims, known []string) bool {
	return !slices.ContainsFunc(claims, func(c string) bool { return !slices.Contains(known, c) })
}

// consoleHost reports whether the console answers under a name.
func (a *App) consoleHost(name string) bool {
	hosts := slices.Clone(a.Config.AllowedHosts)
	if u, err := url.Parse(a.API.PublicURL); err == nil {
		hosts = append(hosts, u.Hostname())
	}
	return slices.ContainsFunc(hosts, func(h string) bool {
		return strings.EqualFold(strings.TrimSuffix(strings.Trim(h, "[]"), "."), name)
	})
}

func (s *sharedConsole) askForName(ctx context.Context, name string) error {
	return s.root.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := store.ListListenerNames(ctx, tx)
		if err != nil {
			return err
		}
		waiting := 0
		for _, r := range rows {
			if r.State == store.ListenerNameWaiting {
				waiting++
			}
		}
		if waiting >= maxWaitingNames || s.root.nameState(rows, s.tenant, name) != store.ListenerNameWaiting {
			return nil
		}
		return s.root.putName(ctx, tx, store.ListenerName{TenantID: s.tenant, Name: name, State: store.ListenerNameWaiting, DecidedBy: "system"})
	})
}

// putName stores a decision, or a question, with its entry in the platform's
// history.
func (a *App) putName(ctx context.Context, tx *sql.Tx, n store.ListenerName) error {
	n.Changed = a.Service.Clock.Now()
	if err := store.PutListenerName(ctx, tx, n); err != nil {
		return err
	}
	return a.nameChanged(ctx, tx, n, n.State)
}

func (a *App) nameChanged(ctx context.Context, tx *sql.Tx, n store.ListenerName, what string) error {
	if err := a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: n.DecidedBy, Action: "listener_name." + what, ObjectType: "listener_name", ObjectID: n.Name,
		Detail: map[string]any{"tenant": n.TenantID, "subdomains": n.Subdomains, "claims": n.Claims}}); err != nil {
		return err
	}
	return a.checkListenerNames(ctx, tx)
}

// validatedNames are the names of issued certificates that were checked
// through the listeners before the platform kept a list.
func (s *sharedConsole) validatedNames(ctx context.Context, q store.Querier) ([]string, error) {
	var providers []string
	for _, d := range s.root.validation.Definitions(challenge.Cell{}) {
		providers = append(providers, d.ID)
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT lower(n.value) FROM certificates c, json_each(c.names) n
		WHERE c.archived=0 AND EXISTS(SELECT 1 FROM versions v WHERE v.certificate_id=c.id)
		AND EXISTS(SELECT 1 FROM json_each(c.dns_profile_ids) d JOIN dns_profiles p ON p.id=d.value WHERE p.provider IN (SELECT value FROM json_each(?)))
		AND n.value<>'' AND n.value NOT LIKE '*%' ORDER BY 1`, jsonList(providers))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(name))
	}
	return out, rows.Err()
}

// checkListenerNames keeps the alert about waiting names. Its text is for
// platform administrators only.
func (a *App) checkListenerNames(ctx context.Context, tx *sql.Tx) error {
	rows, err := store.ListListenerNames(ctx, tx)
	if err != nil {
		return err
	}
	var names []string
	waiting := 0
	for _, n := range rows {
		if n.State != store.ListenerNameWaiting {
			continue
		}
		if waiting++; waiting <= 5 {
			names = append(names, n.Name)
		}
	}
	if waiting == 0 {
		return a.Platform.Audit.CloseAlert(ctx, tx, "system", listenerNamesObject, ConditionListenerNames)
	}
	list := strings.Join(names, ", ")
	if waiting > len(names) {
		list += fmt.Sprintf(" and %d more", waiting-len(names))
	}
	return a.Platform.Audit.RaiseAlert(ctx, tx, "system", listenerNamesObject, ConditionListenerNames,
		"A tenant needs permission for names that a CA checks through this server: "+list+". Their certificates wait until you allow or refuse the names.")
}

// listenerNames is the list for platform administrators.
func (a *App) listenerNames(ctx context.Context) ([]httpapi.ListenerName, error) {
	rows, err := store.ListListenerNames(ctx, a.Platform.DB.SQL())
	if err != nil {
		return nil, err
	}
	out := []httpapi.ListenerName{}
	for _, r := range rows {
		n := httpapi.ListenerName{Tenant: r.TenantID, Name: r.Name, Subdomains: r.Subdomains, State: r.State, DecidedBy: r.DecidedBy, Changed: r.Changed,
			Claims: a.claims(rows, r.TenantID, r.Name, r.Subdomains)}
		if !r.Subdomains {
			// What the next use will find.
			n.State = a.nameState(rows, r.TenantID, r.Name)
		}
		if n.State == store.ListenerNameWaiting {
			n.Domain = registrable(r.Name)
		}
		out = append(out, n)
	}
	return out, nil
}

// registrable is the domain that somebody registered for a name, or nothing for
// an address and for a name that is itself a public suffix.
func registrable(name string) string {
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return ""
	}
	return domain
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// decideListenerName is the decision of a platform administrator about what the
// page showed: d.State and d.Claims.
func (a *App) decideListenerName(ctx context.Context, actor string, d httpapi.NameDecision) error {
	d.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Name), "."))
	if _, err := netip.ParseAddr(d.Name); err != nil && (len(d.Name) > 253 || !hostName.MatchString(d.Name)) {
		return fmt.Errorf("%w: enter a host name, for example www.example.com", lifecycle.ErrInvalid)
	}
	if d.Subdomains && registrable(d.Name) == "" {
		return fmt.Errorf("%w: the domain %s covers names of many owners. Enter a registered domain, for example example.com", lifecycle.ErrInvalid, d.Name)
	}
	return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		if t, err := store.GetTenant(ctx, tx, d.Tenant); err != nil {
			return err
		} else if t.State == "deleted" {
			return store.ErrNotFound
		}
		rows, err := store.ListListenerNames(ctx, tx)
		if err != nil {
			return err
		}
		state := ""
		if i := slices.IndexFunc(rows, func(r store.ListenerName) bool {
			return r.TenantID == d.Tenant && r.Name == d.Name && r.Subdomains == d.Subdomains
		}); i >= 0 {
			if state = rows[i].State; !d.Subdomains {
				state = a.nameState(rows, d.Tenant, d.Name)
			}
		}
		if state != d.State {
			return fmt.Errorf("%w: somebody else has decided about this name. Reload the page", lifecycle.ErrConflict)
		}
		n := store.ListenerName{TenantID: d.Tenant, Name: d.Name, Subdomains: d.Subdomains, DecidedBy: actor}
		switch {
		case d.Decision == httpapi.NameAllow:
			n.State, n.Claims = store.ListenerNameAllowed, a.claims(rows, d.Tenant, d.Name, d.Subdomains)
			if !within(n.Claims, d.Claims) {
				return a.claimed(ctx, tx, n)
			}
		case d.Decision == httpapi.NameRefuse && !d.Subdomains:
			n.State = store.ListenerNameRefused
		case d.Decision == httpapi.NameRemove && state != "":
			if err := store.DeleteListenerName(ctx, tx, n); err != nil {
				return err
			}
			return a.nameChanged(ctx, tx, n, "removed")
		default:
			return fmt.Errorf("%w: choose allow, refuse or remove", lifecycle.ErrInvalid)
		}
		if err := a.putName(ctx, tx, n); err != nil {
			return err
		}
		if !d.Subdomains {
			return nil
		}
		// The domain answers what waited below it and replaces single names.
		rows = append(rows, n)
		for _, r := range rows {
			if r.TenantID == d.Tenant && !r.Subdomains && r.State != store.ListenerNameRefused && below(r.Name, d.Name) && len(a.claims(rows, d.Tenant, r.Name, false)) == 0 {
				if err := store.DeleteListenerName(ctx, tx, r); err != nil {
					return err
				}
			}
		}
		return a.checkListenerNames(ctx, tx)
	})
}

// claimed refuses a permission whose overlap the administrator has not seen.
func (a *App) claimed(ctx context.Context, q store.Querier, n store.ListenerName) error {
	var who []string
	for _, c := range n.Claims {
		id, other := strings.CutPrefix(c, tenantClaim)
		if !other {
			who = append(who, "the console")
			continue
		}
		t, err := store.GetTenant(ctx, q, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		who = append(who, t.Name)
	}
	return fmt.Errorf("%w: %s belongs, completely or in part, to %s. Reload the page and decide again", lifecycle.ErrConflict, n.Name, strings.Join(who, ", "))
}
