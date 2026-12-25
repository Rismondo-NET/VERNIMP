package httpapi

import (
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type secretStoreUseView struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// secretStoreView is a store without its secret ID, which is never shown again.
type secretStoreView struct {
	ID              string               `json:"id"`
	Name            string               `json:"name"`
	Address         string               `json:"address"`
	TrustedRootsPEM string               `json:"trustedRootsPem"`
	Namespace       string               `json:"namespace"`
	RoleID          string               `json:"roleId"`
	Revision        int64                `json:"revision"`
	UsedBy          []secretStoreUseView `json:"usedBy"`
}

// storedInView is where a credential is read from: a place and the names of
// fields, for administrators only.
type storedInView struct {
	StoreID string            `json:"storeId"`
	Mount   string            `json:"mount"`
	Path    string            `json:"path"`
	Fields  map[string]string `json:"fields"`
}

// storedIn says where credentials are, and says nothing to anybody but an
// administrator in the console.
func (s *Server) storedIn(c *call) (map[string]store.StoreCredentialUse, error) {
	all, err := s.as(c).StoredIn(c.r.Context())
	if errors.Is(err, authz.ErrRole) {
		return nil, nil
	}
	return all, err
}

func viewStoredIn(all map[string]store.StoreCredentialUse, id string) *storedInView {
	u, found := all[id]
	if !found {
		return nil
	}
	v := &storedInView{StoreID: u.StoreID, Mount: u.Mount, Path: u.Path, Fields: map[string]string{}}
	for _, f := range u.Fields {
		v.Fields[f.Name] = f.From
	}
	return v
}

func (s *Server) listSecretStores(c *call) (int, any, error) {
	all, err := s.as(c).SecretStores(c.r.Context())
	if err != nil {
		return failed(err)
	}
	out := make([]secretStoreView, len(all))
	for i, st := range all {
		out[i] = secretStoreView{ID: st.ID, Name: st.Name, Address: st.Address, TrustedRootsPEM: st.TrustedRootsPEM, Namespace: st.Namespace,
			RoleID: st.RoleID, Revision: st.Revision, UsedBy: []secretStoreUseView{}}
		for _, u := range st.Uses {
			out[i].UsedBy = append(out[i].UsedBy, secretStoreUseView{u.Kind, u.ID, u.Name})
		}
	}
	return ok(map[string]any{"secretStores": out})
}

type secretStoreInput struct {
	Name            string      `json:"name"`
	Address         string      `json:"address"`
	TrustedRootsPEM string      `json:"trustedRootsPem"`
	Namespace       string      `json:"namespace"`
	RoleID          string      `json:"roleId"`
	SecretID        secretField `json:"secretId"`
	Revision        int64       `json:"revision"`
}

func (in secretStoreInput) input() lifecycle.SecretStoreInput {
	return lifecycle.SecretStoreInput{Name: in.Name, Address: in.Address, TrustedRootsPEM: in.TrustedRootsPEM, Namespace: in.Namespace,
		RoleID: in.RoleID, SecretID: in.SecretID.value, Revision: in.Revision}
}

func (s *Server) createSecretStore(c *call) (int, any, error) {
	var in secretStoreInput
	defer func() { in.SecretID.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	st, err := s.as(c).CreateSecretStore(c.r.Context(), in.input())
	if err != nil {
		return failed(err)
	}
	return made(created{st.ID})
}

// secretStoreConfirmation is what a person confirms: everything but the secret ID,
// and whether there is a new one.
type secretStoreConfirmation struct {
	Action           string `json:"action"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Address          string `json:"address"`
	TrustedRootsPEM  string `json:"trustedRootsPem"`
	Namespace        string `json:"namespace"`
	RoleID           string `json:"roleId"`
	SecretIDReplaced bool   `json:"secretIdReplaced"`
	Revision         int64  `json:"revision"`
}

func (s *Server) changeSecretStore(c *call) (int, any, error) {
	var in struct {
		secretStoreInput
		confirmation
	}
	defer func() { in.SecretID.value.Zero(); in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	ctx, err := s.actionConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, lifecycle.SecretStoreChange,
		secretStoreConfirmation{lifecycle.SecretStoreChange, c.id(), in.Name, in.Address, in.TrustedRootsPEM, in.Namespace, in.RoleID, !in.SecretID.value.IsZero(), in.Revision})
	if err != nil {
		return failed(err)
	}
	if err := s.as(c).ChangeSecretStore(ctx, c.id(), in.input()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) reauthSecretStore(c *call) (int, any, error) {
	var in secretStoreConfirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	in.Action, in.ID = lifecycle.SecretStoreChange, c.id()
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, in)
	return s.leaveToConfirm(c, departure, err)
}

func (s *Server) deleteSecretStore(c *call) (int, any, error) {
	if err := s.as(c).DeleteSecretStore(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

// testSecretStore answers with names of fields, never with a value or its length.
func (s *Server) testSecretStore(c *call) (int, any, error) {
	var in struct {
		Mount string `json:"mount"`
		Path  string `json:"path"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	names, err := s.as(c).TestSecretStore(c.r.Context(), c.id(), in.Mount, in.Path)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"fields": list(names)})
}
