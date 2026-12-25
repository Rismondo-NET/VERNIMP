package lifecycle

import (
	"context"
	"database/sql"
	"reflect"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DevicePortChange preserves the host, device lock, trust and all references.
type DevicePortChange struct {
	Host    string `json:"host"`
	Current int    `json:"current"`
	Port    int    `json:"port"`
}

// connectionIdle refuses a change of the device while a job runs or waits for it.
func connectionIdle(ctx context.Context, q store.Querier, p store.ConnectionProfile) error {
	var busy bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE lock_key=? AND state IN ('queued','running'))`, store.DeviceLockKey(p)).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return conflictf("wait for the job on this connection to finish")
	}
	return nil
}

func (a Acting) ChangeDevicePort(ctx context.Context, id string, in DevicePortChange, given Credential) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if in.Port < 1 || in.Port > 65535 || in.Port == in.Current || given.Typed.IsZero() && given.From == nil {
		return invalid("enter a different port and the API token for that port")
	}
	s := a.s
	db := s.DB.SQL()
	if err := requireGlobalAdministrator(ctx, db, a.who.ID); err != nil {
		return err
	}
	p, err := store.GetConnectionProfile(ctx, db, id)
	if err != nil {
		return err
	}
	if p.Port != in.Current || p.Host != in.Host {
		return conflictf("the address changed. Reload the connection before trying again")
	}
	adapter, err := s.Adapters.Get(p.Adapter)
	if err != nil {
		return err
	}
	m := adapter.Manifest()
	if p.DeviceIdentity == "" || m.Connection != nil || m.Capabilities.AsyncExternalActor || m.Capabilities.InProcess {
		return invalid("choose a device that has already reported its identity")
	}
	key := store.DeviceLockKey(p)
	release, ok := s.Engine.TryReadLock(key)
	if !ok {
		return conflictf("this connection is busy. Wait until its current check or delivery finishes")
	}
	defer release()
	check := func(q store.Querier) error {
		held, err := backup.NotContactedProfiles(ctx, q)
		if err != nil {
			return err
		}
		if held[id] {
			return conflictf("check the original connection after restore before changing its port")
		}
		return connectionIdle(ctx, q, p)
	}
	if err := check(db); err != nil {
		return err
	}
	answers, err := s.Environments.ResolveDevice(ctx, s.Guard, p.Environment, p.Host, p.AllowLoopback)
	if err != nil {
		return err
	}
	if err := s.checkOneProfilePerDevice(ctx, id, p.Adapter, p.Host, in.Port); err != nil {
		return err
	}
	scope, err := s.connectionChangeScope(ctx, db, approval.ActionCredentialReplace, p)
	if err != nil {
		return err
	}
	need, err := s.Approvals.Need(ctx, db, scope)
	if err != nil {
		return err
	}
	if !need.Covered() {
		return &approval.RequiredError{Scope: scope, Need: need}
	}
	token, err := s.resolveConnection(ctx, adapter, given)
	if err != nil {
		return err
	}
	event := audit.Event{Actor: a.who.ID, Action: "connection_profile.port_check", ObjectType: "connection_profile", ObjectID: id, Detail: map[string]any{"previousPort": p.Port, "port": in.Port}}
	intent := event
	intent.Action += ".intent"
	if err := s.Audit.Append(ctx, intent); err != nil {
		return err
	}
	next := p
	next.Port = in.Port
	matches, err := s.Deployer.CheckDevicePort(ctx, next, token.value)
	if err != nil || !matches {
		event.Outcome = audit.OutcomeFailed
		if e := s.Audit.Append(ctx, event); e != nil {
			return e
		}
		if err != nil {
			return conflictf("could not verify the device on that port. Check its certificate, port and API token. The connection is unchanged")
		}
		return conflictf("a different device answered. Use a separate connection for that device")
	}
	event.Action = "connection_profile.port_changed"
	return s.changed(ctx, a.who.ID, "connection_profile", id, "connection_profile.credential_replaced", func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := check(tx); err != nil {
			return err
		}
		now, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, p) {
			return conflictf("the connection changed during the check. Review it again")
		}
		if err := s.Environments.CheckDevice(ctx, &netguard.Guard{Resolver: checkedAnswer(answers)}, p.Environment, p.Host, p.AllowLoopback); err != nil {
			return err
		}
		current, err := s.connectionChangeScope(ctx, tx, approval.ActionCredentialReplace, now)
		if err != nil {
			return err
		}
		if _, err := s.Approvals.Admit(ctx, tx, current, a.who.ID, id); err != nil {
			return err
		}
		secret, err := s.put(ctx, tx, id, keystore.PurposeDeviceToken, token)
		if err != nil {
			return err
		}
		if err := store.SetConnectionCredential(ctx, tx, id, secret); err != nil {
			return err
		}
		if err := s.Keys.DropSuperseded(ctx, tx, id, keystore.PurposeDeviceToken, secret, now.AuthSecretID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE connection_profiles SET port=? WHERE id=?`, in.Port, id); err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "connection_profile", id, deploy.ConditionDeviceIdentity); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, event)
	})
}
