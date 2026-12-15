package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// HostSettings is deliberately a small projection, never the configuration
// file. Listener addresses describe configuration, not reachability.
type HostSettings struct {
	ConsoleListen string   `json:"consoleListen"`
	AgentListen   string   `json:"agentListen"`
	AllowedHosts  []string `json:"allowedHosts"`
	PublicAllowed bool     `json:"publicAllowed"`
	FileTLS       bool     `json:"fileTLS"`
	TickSeconds   int      `json:"tickSeconds"`
}

// ConsoleAddress keeps the agent preference separate from the server identity.
// SelectedURL remains visible when its port, allowed name or TLS coverage changes.
type ConsoleAddress struct {
	DefaultURL   string                     `json:"defaultUrl"`
	ServerURL    string                     `json:"serverUrl"`
	PublicURL    string                     `json:"publicUrl"`
	Options      []string                   `json:"options"`
	AgentURL     string                     `json:"agentUrl"`
	SelectedURL  string                     `json:"selectedUrl"`
	Revision     string                     `json:"revision"`
	TLSEndpoint  *deploy.ConsoleTLSEndpoint `json:"tlsEndpoint,omitempty"`
	HostSettings *HostSettings              `json:"hostSettings,omitempty"`
}

func (v *ConsoleAddress) apply(selected string, version int64) {
	v.SelectedURL = selected
	v.AgentURL = v.PublicURL
	if v.PublicURL == "" && slices.Contains(v.Options, selected) {
		v.AgentURL = selected
	}
	// A stale form must also detect a restart with different choices, and
	// an intervening edit that was later reversed.
	state := fmt.Sprintf("%d %q %q %q %q %q", version, v.DefaultURL, v.PublicURL, v.ServerURL, selected, v.Options)
	v.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(state)))
}

func (s *Service) consoleAddress(ctx context.Context, q store.Querier) (ConsoleAddress, error) {
	selected, version, err := store.GetAgentConsoleAddress(ctx, q)
	if err != nil {
		return ConsoleAddress{}, err
	}
	server, _, err := store.GetServerConsoleAddress(ctx, q)
	if err != nil {
		return ConsoleAddress{}, err
	}
	view := ConsoleAddress{PublicURL: s.ConsolePublicURL, DefaultURL: s.ConsoleDefaultURL, ServerURL: server,
		Options: []string{}, TLSEndpoint: s.Deployer.ConsoleTLSEndpoint(), HostSettings: s.HostSettings}
	if s.AgentConsoleOptions != nil {
		view.Options = append(view.Options, s.AgentConsoleOptions(ctx)...)
		slices.Sort(view.Options)
		view.Options = slices.Compact(view.Options)
	}
	view.apply(selected, version)
	return view, nil
}

func (a Acting) ConsoleAddress(ctx context.Context) (ConsoleAddress, error) {
	if err := a.allow(authz.Manage); err != nil {
		return ConsoleAddress{}, err
	}
	return a.s.consoleAddress(ctx, a.s.DB.SQL())
}

func (a Acting) SetConsoleAddress(ctx context.Context, selected, revision string, server bool) (ConsoleAddress, error) {
	if approval.IsMCP(ctx) {
		return ConsoleAddress{}, authz.ErrRole
	}
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return ConsoleAddress{}, err
	}
	if !hexPin.MatchString(revision) {
		return ConsoleAddress{}, invalid("supply the console address revision")
	}
	var view ConsoleAddress
	reload := false
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		user, err := store.GetUser(ctx, tx, a.who.ID)
		if err != nil {
			return err
		}
		if user.Disabled || !authz.Allow(authz.Role(user.Role), authz.Manage) {
			return authz.ErrRole
		}
		view, err = a.s.consoleAddress(ctx, tx)
		if err != nil {
			return err
		}
		if revision != view.Revision {
			return conflictf("the console address or available names changed. Reload the settings and try again")
		}
		if server {
			if selected != "" && (!slices.Contains(view.Options, selected) || selected == view.DefaultURL) {
				return invalid("choose an eligible HTTPS address or use the installation default")
			}
			effective := selected
			if effective == "" {
				effective = view.DefaultURL
			}
			reload = effective != view.PublicURL
			if selected == view.ServerURL && !reload {
				return nil
			}
			if reload && a.s.ReloadConsoleAddress == nil {
				return conflictf("this server cannot reload the console address")
			}
			version, err := store.SetServerConsoleAddress(ctx, tx, selected, view.DefaultURL)
			if err != nil {
				return err
			}
			before := view.ServerURL
			view.ServerURL = selected
			// publicUrl and agentUrl continue to describe the running process.
			view.apply(view.SelectedURL, version)
			return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "console.address_saved", ObjectType: "system", ObjectID: "console", Outcome: audit.OutcomeOK,
				Detail: map[string]any{"previous": before, "selected": selected, "reload_requested": reload}})
		}
		if selected != "" && (view.PublicURL != "" || !slices.Contains(view.Options, selected)) {
			return invalid("choose an available console address or clear the agent link")
		}
		if selected == view.SelectedURL {
			return nil
		}
		previous := view.SelectedURL
		version, err := store.SetAgentConsoleAddress(ctx, tx, selected)
		if err != nil {
			return err
		}
		view.apply(selected, version)
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "agent.console_address_changed",
			ObjectType: "system", ObjectID: "console", Outcome: audit.OutcomeOK,
			Detail: map[string]any{"previous": previous, "selected": selected}})
	})
	if err == nil && reload {
		a.s.ReloadConsoleAddress()
	}
	return view, err
}

// AgentConsoleURL rechecks the full origin at each successful poll. A missing
// or unavailable preference must never prevent an agent from receiving work.
func (s *Service) AgentConsoleURL(ctx context.Context) string {
	if s.ConsolePublicURL != "" {
		return s.ConsolePublicURL
	}
	selected, _, err := store.GetAgentConsoleAddress(ctx, s.DB.SQL())
	if err != nil || selected == "" || s.AgentConsoleOptions == nil || !slices.Contains(s.AgentConsoleOptions(ctx), selected) {
		return ""
	}
	return selected
}
