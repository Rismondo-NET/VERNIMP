package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// UpdateConnectionProfile edits the name and, where allowed, the environment.
func (a Acting) UpdateConnectionProfile(ctx context.Context, id string, name, environment *string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	if name != nil {
		if err := checkName(*name); err != nil {
			return err
		}
	}
	var checkedEnvironment string
	if environment != nil {
		if err := checkEnvironment(*environment); err != nil {
			return err
		}
		p, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
		if err != nil {
			return err
		}
		checkedEnvironment = p.Environment
		if *environment != p.Environment {
			adapter, err := s.Adapters.Get(p.Adapter)
			if err != nil {
				return err
			}
			manifest := adapter.Manifest()
			if manifest.Connection != nil || manifest.Capabilities.AsyncExternalActor {
				return conflictf("this connection's environment is set by the adapter or by computer enrollment")
			}
			if err := checkLoopback(*environment, p.AllowLoopback); err != nil {
				return err
			}
			if !manifest.Capabilities.InProcess {
				if err := s.Environments.CheckDevice(ctx, s.Guard, *environment, p.Host, p.AllowLoopback); err != nil {
					return err
				}
			}
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if environment != nil && p.Environment != checkedEnvironment {
			return refusal(conflictf, cause.ConnectionChanged, nil)
		}
		oldName, oldEnvironment := p.Name, p.Environment
		reclassified := environment != nil && *environment != p.Environment
		if reclassified {
			if target := slices.Index(environmentOrder, *environment); target < slices.Index(environmentOrder, p.Environment) {
				hasHigher, err := store.ConnectionHasCertificatesIn(ctx, tx, id, environmentOrder[target+1:])
				if err != nil {
					return err
				}
				if hasHigher {
					return refusal(conflictf, cause.ConnectionInUseByHigherEnvironment, nil)
				}
			}
			use, err := store.GetConnectionUse(ctx, tx, p)
			if err != nil {
				return err
			}
			if use.Production || use.EnrolledHost {
				return conflictf("the environment is fixed because this connection is used in production or belongs to an enrolled host")
			}
			p.Environment = *environment
		}
		if name != nil {
			p.Name = *name
		}
		if p.Name == oldName && !reclassified {
			return nil
		}
		if err := store.UpdateConnectionProfile(ctx, tx, p, reclassified); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "connection_profile.updated", ObjectType: "connection_profile", ObjectID: id,
			Detail: map[string]any{"name": p.Name, "previous_name": oldName, "environment": p.Environment, "previous_environment": oldEnvironment}})
	})
}

// DeleteConnectionProfile removes an unused connection after its current name is confirmed.
func (a Acting) DeleteConnectionProfile(ctx context.Context, id, confirmName string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		use, err := store.GetConnectionUse(ctx, tx, p)
		if err != nil {
			return err
		}
		if use.Consumers || use.EnrolledHost {
			return conflictf("a consumer or enrolled host still uses this connection")
		}
		if confirmName != p.Name {
			return conflictf("type the current connection name exactly as shown")
		}
		return a.deleteConnection(ctx, tx, p)
	})
}

// deleteConnection removes a connection that the caller found unused.
func (a Acting) deleteConnection(ctx context.Context, tx *sql.Tx, p store.ConnectionProfile) error {
	if names, err := store.LocalKeyCertificateNames(ctx, tx, p.ID); err != nil {
		return err
	} else if len(names) != 0 {
		return conflictf("the private keys of these certificates are made on this computer: %s. Delete the certificates permanently first", strings.Join(names, ", "))
	}
	if _, err := a.s.Audit.CloseRemovedObject(ctx, tx, "connection_profile", p.ID, p.Name); err != nil {
		return err
	}
	if err := store.DeleteConnectionProfile(ctx, tx, p.ID); err != nil {
		return err
	}
	return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "connection_profile.deleted", ObjectType: "connection_profile", ObjectID: p.ID,
		Detail: map[string]any{"name": p.Name, "environment": p.Environment}})
}
