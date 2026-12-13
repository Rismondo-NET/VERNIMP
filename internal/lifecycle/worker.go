package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (a Acting) ListWorkerHosts(ctx context.Context) ([]workerchan.Host, error) {
	scope := a.teamScope()
	global := authz.Allow(scope.Global, authz.Read)
	if !global && !scope.MayUseTeamAction(authz.Read) {
		return nil, authz.ErrRole
	}
	if a.s.Workers == nil {
		return []workerchan.Host{}, nil
	}
	hosts, err := a.s.Workers.Hosts(ctx)
	if err != nil || global {
		return hosts, err
	}
	visible := make([]workerchan.Host, 0)
	for _, host := range hosts {
		if host.ConnectionID == "" {
			continue
		}
		ids, err := store.ConnectionTeamIDs(ctx, a.s.DB.SQL(), host.ConnectionID)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(ids, func(id string) bool {
			_, err := scope.Authorize(authz.Read, id)
			return err == nil
		}) {
			visible = append(visible, host)
		}
	}
	return visible, nil
}

type WorkerEnrolmentInput struct {
	Hostname    string `json:"hostname"`
	Address     string `json:"address"`
	Environment string `json:"environment"`
}

func (s *Service) workerAddress(environment, address string) (string, error) {
	if err := checkEnvironment(environment); err != nil {
		return "", err
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" {
		return "", invalid("the expected worker address must be an IP literal")
	}
	addr = addr.Unmap()
	if err := s.Environments.DevicePolicy(environment, environment == store.EnvLab).Check(addr.String(), addr); err != nil {
		return "", fmt.Errorf("%w: the worker address must belong to the configured %s device addresses", authz.ErrEnvironment, environment)
	}
	return addr.String(), nil
}

func (a Acting) CreateWorkerEnrolment(ctx context.Context, in WorkerEnrolmentInput) (vault.Secret, time.Time, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return vault.Secret{}, time.Time{}, err
	}
	if a.s.Workers == nil {
		return vault.Secret{}, time.Time{}, conflictf("enable the worker HTTPS listener first")
	}
	if !internalca.ValidDNSName(in.Hostname) {
		return vault.Secret{}, time.Time{}, invalid("the worker name must be a lower-case DNS hostname")
	}
	address, err := a.s.workerAddress(in.Environment, in.Address)
	if err != nil {
		return vault.Secret{}, time.Time{}, err
	}
	return a.s.Workers.CreateEnrolment(ctx, a.who.ID, in.Hostname, address, in.Environment)
}

func (a Acting) ConfirmWorkerHost(ctx context.Context, id, fp string) (workerchan.Host, error) {
	return a.confirmWorkerHost(ctx, id, fp, "")
}

func (a Acting) AdoptWorkerHost(ctx context.Context, id, fp, environment string) (workerchan.Host, error) {
	if err := a.allow(authz.Manage); err != nil {
		return workerchan.Host{}, err
	}
	if err := checkEnvironment(environment); err != nil {
		return workerchan.Host{}, err
	}
	return a.confirmWorkerHost(ctx, id, fp, environment)
}

func (a Acting) confirmWorkerHost(ctx context.Context, id, fp, environment string) (workerchan.Host, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return workerchan.Host{}, err
	}
	if a.s.Workers == nil {
		return workerchan.Host{}, conflictf("enable the worker HTTPS listener first")
	}
	if len(fp) != 64 {
		return workerchan.Host{}, invalid("confirm the complete reviewed key fingerprint")
	}
	h, err := a.s.Workers.Confirm(ctx, a.who.ID, id, fp, a.s.WorkerAdapter, func(tx *sql.Tx, h workerchan.Host) error {
		if h.EnrollmentMethod == "adoption" {
			if environment == "" {
				return invalid("confirm the environment of the host requesting adoption")
			}
			if environment != h.Environment {
				return conflictf("the host address does not match the reviewed environment")
			}
		} else if environment != "" {
			return invalid("only adoption requests take an environment")
		}
		return a.admitWorker(ctx, tx, h)
	})
	return h, workerStateError(err)
}

func (a Acting) ReinstateWorkerHost(ctx context.Context, id, fp string) (workerchan.Host, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return workerchan.Host{}, err
	}
	if a.s.Workers == nil {
		return workerchan.Host{}, conflictf("enable the worker HTTPS listener first")
	}
	if len(fp) != 64 {
		return workerchan.Host{}, invalid("confirm the complete reviewed key fingerprint")
	}
	h, err := a.s.Workers.Reinstate(ctx, a.who.ID, id, fp, func(tx *sql.Tx, h workerchan.Host) error {
		return a.admitWorker(ctx, tx, h)
	})
	return h, workerStateError(err)
}

func (a Acting) admitWorker(ctx context.Context, tx *sql.Tx, h workerchan.Host) error {
	if _, err := a.s.workerAddress(h.Environment, h.Address); err != nil {
		return err
	}
	_, err := a.s.Approvals.Admit(ctx, tx, approval.Scope{Action: approval.ActionConfirmWorker, WorkerHost: h.ID}, a.who.ID, "worker_host:"+h.ID)
	return err
}

func workerStateError(err error) error {
	if errors.Is(err, workerchan.ErrConflict) {
		return conflictf("the worker or the reviewed key fingerprint does not match the required state")
	}
	return err
}

func (a Acting) RejectWorkerHost(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.disableWorker(ctx, id, true)
}

func (a Acting) RevokeWorkerHost(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.disableWorker(ctx, id, false)
}

func (a Acting) disableWorker(ctx context.Context, id string, reject bool) error {
	if a.s.Workers == nil {
		return store.ErrNotFound
	}
	return workerStateError(a.s.Workers.Disable(ctx, a.who.ID, id, reject))
}

// workerRole cannot be attached to a console account; its caller must still
// prove a bootstrap credential or current TLS identity for every request.
const workerRole authz.Role = "worker_channel"

// WorkerActor is the protocol entry point, not an authenticated user.
func WorkerActor() Actor { return Actor{Role: workerRole} }

func (a Acting) StoreWorkerLinuxPassword(ctx context.Context, id string, value vault.Secret) (string, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return "", err
	}
	if a.s.Workers == nil {
		return "", workerchan.ErrUnavailable
	}
	ref, err := a.s.Workers.StoreLinuxPassword(ctx, a.who.ID, id, value)
	switch {
	case errors.Is(err, workerchan.ErrInvalid):
		return "", invalid("enter a PKCS#12 password of 1 to 256 bytes")
	case errors.Is(err, workerchan.ErrConflict):
		return "", conflictf("the password requires an active Linux host")
	default:
		return ref, err
	}
}

type WorkerInput struct {
	Adoption                     bool
	Hostname, Version            string
	LegacyMode                   string
	CSR                          []byte
	Code, Receipt, ArtifactToken vault.Secret
	ID, Lease                    string
	Report                       workerchan.Report
	AgentPoll                    workerchan.AgentPoll
}

func (a Acting) WorkerRequest(ctx context.Context, action, address string, leaf *x509.Certificate, decode func() (WorkerInput, error)) (any, error) {
	if a.who.Role != workerRole {
		return nil, authz.ErrRole
	}
	c := a.s.Workers
	if c == nil {
		return nil, workerchan.ErrUnavailable
	}
	var peer workerchan.Peer
	var peerErr error
	if action != "enrol" && action != "claim" {
		peer, peerErr = c.Authenticate(ctx, leaf, address)
		if peerErr != nil && !errors.Is(peerErr, workerchan.ErrSource) {
			return nil, peerErr
		}
	}
	if err := a.s.checkRestore(ctx); err != nil {
		return nil, err
	}
	in, err := decode()
	defer in.Code.Zero()
	defer in.Receipt.Zero()
	defer in.ArtifactToken.Zero()
	if err != nil {
		return nil, workerchan.ErrInvalid
	}
	if peerErr != nil {
		return nil, peerErr
	}
	switch action {
	case "enrol":
		if in.Adoption {
			if in.Code.Len() != 0 {
				return nil, workerchan.ErrInvalid
			}
			return c.RequestAdoption(ctx, in.Hostname, address, in.Receipt, in.CSR)
		}
		return c.Enrol(ctx, in.Hostname, address, in.Code, in.Receipt, in.CSR)
	case "claim":
		return c.Claim(ctx, address, in.Receipt)
	case "renew":
		return c.Renew(ctx, peer)
	case "poll":
		return c.PollBinary(ctx, peer, in.Version, in.LegacyMode, in.AgentPoll)
	case "agent":
		data, hash, err := c.AgentBinary(ctx, peer, in.Version, in.Lease)
		return WorkerAgentBinary{Data: data, SHA256: hash}, err
	case "agent_proof":
		return c.AgentProof(ctx, peer, in.Version, in.Lease)
	case "artifact":
		return c.Artifact(ctx, peer, in.ID, in.Lease, in.ArtifactToken)
	case "report":
		return nil, c.Report(ctx, peer, in.Report)
	}
	return nil, workerchan.ErrInvalid
}

func (s *Service) workerPairScope(ctx context.Context, sc *approval.Scope) error {
	var id string
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT id FROM worker_hosts WHERE connection_id=?`, sc.Connection).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil {
		sc.WorkerHost = id
	}
	return err
}
