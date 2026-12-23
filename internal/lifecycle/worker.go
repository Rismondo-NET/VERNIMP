package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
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
	if err := s.Environments.AgentPolicy(environment).Check(addr.String(), addr); err != nil {
		if s.Environments.Restricted() {
			return "", fmt.Errorf("%w: the worker address is in no %s network assigned to this tenant. Ask the platform administrator to assign the network of the host", authz.ErrEnvironment, environment)
		}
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
	current, err := workerchan.GetHost(ctx, a.s.DB.SQL(), id)
	if err != nil {
		return workerchan.Host{}, err
	}
	// Only an unassigned adoption request takes a chosen environment. A known
	// environment is derived from the source address and only confirmed here.
	assign := ""
	if current.Unassigned {
		// Read first, so the refusal names the network; Confirm decides again
		// in its transaction.
		if err := a.s.adoptionNetworkClaimed(current); err != nil {
			return workerchan.Host{}, err
		}
		if environment == "" {
			return workerchan.Host{}, invalid("choose the environment for the host requesting adoption from an unassigned network")
		}
		assign = environment
	}
	h, err := a.s.Workers.Confirm(ctx, a.who.ID, id, fp, a.s.WorkerAdapter, assign, func(tx *sql.Tx, h workerchan.Host) error {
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
	if errors.Is(err, workerchan.ErrSource) {
		if claimed := a.s.adoptionNetworkClaimed(current); claimed != nil {
			return h, claimed
		}
		return h, conflictf("the host's source address now belongs to a configured environment. Refresh Agents and review the request again")
	}
	if errors.Is(err, workerchan.ErrAdoption) {
		return h, conflictf("this host can no longer be adopted without a code. Reject the request and enroll the host with a code")
	}
	if errors.Is(err, workerchan.ErrInvalid) {
		return h, invalid("choose lab, staging or production")
	}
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
	if err := a.s.workerAddressAllowed(h); err != nil {
		return err
	}
	_, err := a.s.Approvals.Admit(ctx, tx, WorkerConfirmScope(h), a.who.ID, "worker_host:"+h.ID)
	return err
}

// workerAddressAllowed applies WorkerSourceAllowed to a host before an
// administrator confirms, reinstates or lets it deliver.
func (s *Service) workerAddressAllowed(h workerchan.Host) error {
	return s.WorkerSourceAllowed(h.Environment, h.Address, h.ReviewedAddress)
}

// WorkerSourceAllowed is the one rule for a worker host's source address, for
// the console's actions and for every request on the worker channel: the
// address passes its environment's device policy, or the host was adopted from
// a network in no environment for exactly this reviewed address. The reviewed
// address stands in only for the missing network membership (see
// netguard.Policy.CheckReviewed): every other rule of the environment's device
// policy still applies, a reviewed address of another host or another address
// of the same network does not count, and once a configured network holds the
// address that network decides and the association is refused. Nothing here
// changes what a probe or a connection of the environment may reach.
func (s *Service) WorkerSourceAllowed(environment, address, reviewed string) error {
	if err := checkEnvironment(environment); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" {
		return invalid("the expected worker address must be an IP literal")
	}
	addr = addr.Unmap()
	var exact netip.Addr
	if reviewed != "" {
		// A reviewed value that is not an address reviews nothing.
		if r, err := netip.ParseAddr(reviewed); err == nil {
			exact = r
		}
	}
	envs := s.Environments
	policy := envs.AgentPolicy(environment)
	var reserved netguard.AddressList
	if envs.LiveDevices != nil {
		// A grant (even a withdrawn one) owns the address. A host's
		// old reviewed exception must never restore or relabel it.
		current := envs.LiveDevices.Snapshot()
		policy.Within = current.Addresses[environment]
		reserved = current.Reserved
	}
	err = policy.CheckReviewed(addr.String(), addr, exact, envs.InstalledDevices(store.EnvLab), envs.InstalledDevices(store.EnvStaging), envs.InstalledDevices(store.EnvProduction), &reserved)
	if err == nil {
		return nil
	}
	if errors.Is(err, netguard.ErrReviewedAddressClaimed) {
		var known []string
		for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
			if env != environment && envs.Devices(env).Allows(addr.String(), addr) {
				known = append(known, env)
			}
		}
		if len(known) == 0 {
			// Its own environment lists it, and refuses it for its class.
			return fmt.Errorf("%w: the worker address must belong to the configured %s device addresses", authz.ErrEnvironment, environment)
		}
		return fmt.Errorf("%w: the host's reviewed address now belongs to the configured %s device addresses, not to %s; enroll it for that environment",
			authz.ErrEnvironment, strings.Join(known, " and "), environment)
	}
	return fmt.Errorf("%w: the worker address must belong to the configured %s device addresses", authz.ErrEnvironment, environment)
}

// adoptionNetworkClaimed refuses to adopt a host from an unassigned network
// into a chosen environment once a configured network holds its address: the
// environment then follows from that network, and the request has to be
// reviewed again. It applies the rule workerchan.Confirm applies in the
// transaction (the device policy of each environment, as the worker channel
// is given it), reads only, and changes no policy. A host that is not
// unassigned, or whose address does not parse, is left to Confirm.
func (s *Service) adoptionNetworkClaimed(h workerchan.Host) error {
	if !h.Unassigned {
		return nil
	}
	addr, err := netip.ParseAddr(h.Address)
	if err != nil {
		return nil
	}
	var known []string
	for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
		if s.Environments.AgentPolicy(env).Check(h.Address, addr) == nil {
			known = append(known, env)
		}
	}
	if len(known) == 0 {
		return nil
	}
	return conflictf("the host's source address %s now belongs to the configured %s device addresses, so its environment follows from that network and cannot be chosen. "+
		"Refresh Agents and review the request again", h.Address, strings.Join(known, " and "))
}

// WorkerConfirmScope is the approval scope of confirming or adopting a host. An
// unassigned adoption request needs a single-use approval in every environment
// that names the host and the chosen environment; Environment carries the
// choice while the host is still unassigned.
func WorkerConfirmScope(h workerchan.Host) approval.Scope {
	sc := approval.Scope{Action: approval.ActionConfirmWorker, WorkerHost: h.ID}
	if h.Unassigned {
		sc.AdoptionEnvironment, sc.RequireSingleUse = h.Environment, true
	}
	return sc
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

// DeleteWorkerHost deletes a removed or rejected host for good. The connection
// was created for this machine's key and is of no use without the host, so it
// goes too. While a consumer or an issuing CA still depends on the host, it
// stays: enrolling the same key again brings those back to work.
func (a Acting) DeleteWorkerHost(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return store.ErrNotFound
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := workerchan.GetHost(ctx, tx, id)
		if err != nil {
			return err
		}
		if h.State != "revoked" {
			return conflictf("only a removed or rejected host can be deleted. Remove the host first")
		}
		var issues bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_profile_agents WHERE host_id=?)`, id).Scan(&issues); err != nil {
			return err
		}
		if issues {
			return conflictf("a certificate authority still issues through this host. Choose another agent for that CA, or delete the CA profile first")
		}
		var connection store.ConnectionProfile
		if h.ConnectionID != "" {
			if connection, err = store.GetConnectionProfile(ctx, tx, h.ConnectionID); err != nil {
				return err
			}
			use, err := store.GetConnectionUse(ctx, tx, connection)
			if err != nil {
				return err
			}
			if use.Consumers {
				names, err := store.ConnectionConsumerNames(ctx, tx, h.ConnectionID)
				if err != nil {
					return err
				}
				return conflictf("%s the connection of this host: %s. Remove the consumers or move them to another host first", countOf(len(names), "consumer still uses", "consumers still use"), strings.Join(names, ", "))
			}
		}
		if _, err := a.s.Workers.DeleteTx(ctx, tx, a.who.ID, id); errors.Is(err, workerchan.ErrUpdateSlotHeld) {
			return conflictf("an agent update of this host still holds a production update slot. Release the slot under Updates once the update has stopped, then delete the host")
		} else if err != nil {
			return workerStateError(err)
		}
		if h.ConnectionID == "" {
			return nil
		}
		return a.deleteConnection(ctx, tx, connection)
	})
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
	Proposal                     *requesttrack.Proposal
	Destination                  string
	RequestTags                  string
	Adoption                     bool
	Hostname, Version            string
	LegacyMode                   string
	CSR                          []byte
	Code, Receipt, ArtifactToken vault.Secret
	ID, Lease                    string
	Report                       workerchan.Report
	AgentPoll                    workerchan.AgentPoll
}

// WorkerRequest runs one request of an agent. ownRoot says that the agent opened
// the connection with the name of its tenant's agent root; the listener has
// checked that it is this tenant's.
func (a Acting) WorkerRequest(ctx context.Context, action, address string, ownRoot bool, leaf *x509.Certificate, decode func() (WorkerInput, error)) (any, error) {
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
		peer, peerErr = c.AuthenticateAgent(ctx, leaf, address, ownRoot, action == "renew")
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
		return c.Claim(ctx, address, ownRoot, in.Receipt)
	case "renew":
		return c.Renew(ctx, peer, in.AgentPoll.Time)
	case "certificate-requests":
		return nil, a.s.submitDeviceRequest(ctx, peer, "", in.Destination, address, nil, in.RequestTags, in.Proposal)
	case "poll":
		lease, err := c.PollHeld(ctx, peer, in.Version, in.LegacyMode, in.AgentPoll)
		if err != nil {
			return nil, err
		}
		out := WorkerPoll{Lease: lease}
		// An administrator can still decline an existing request during
		// a pause. Its status is independent of permission to send another.
		if in.AgentPoll.Linux == nil {
			out.RequestStatus = latestDeviceRequestStatus(ctx, a.s.DB.SQL(), leaf.Subject.CommonName)
			out.RequestDecisions = deviceRequestDecisions(ctx, a.s.DB.SQL(), leaf.Subject.CommonName, in.RequestTags)
		}
		// Code issuance is optional. A failed policy read must not lose a
		// work lease already committed by PollBinary.
		if policy, err := a.s.effectiveRequestPolicy(ctx, a.s.DB.SQL()); err == nil && !policy.Disabled {
			out.RequestCode = a.s.deviceCodes.issue(a.s.Clock.Now(), leaf.Subject.CommonName, peer)
			if !out.RequestCode.IsZero() && !c.PublishDevice(ctx, out.RequestCode) {
				out.RequestCode.Zero()
				out.RequestCode = vault.Secret{}
			}
			if in.AgentPoll.Linux == nil {
				out.RequestDestinations, err = workerchan.WindowsRequestDestinations(ctx, a.s.DB.SQL(), leaf.Subject.CommonName)
				if err != nil {
					out.RequestDestinations = []string{"auto"}
				} else if len(out.RequestDestinations) > 2 {
					out.RequestScope = proposalScope(ctx, a.s.DB.SQL(), leaf.Subject.CommonName, a.s.Clock.Now())
				}
			}
		}
		return out, nil
	case "agent":
		file, hash, err := c.AgentBinary(ctx, peer, in.Version, in.Lease)
		return WorkerAgentBinary{File: file, SHA256: hash,
			CutOff: func(ctx context.Context) error { return c.AgentDownloadCutOff(ctx, in.Lease) }}, err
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
	return workerPairScopeOn(ctx, s.DB.SQL(), sc)
}

func workerPairScopeOn(ctx context.Context, q store.Querier, sc *approval.Scope) error {
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM worker_hosts WHERE connection_id=?`, sc.Connection).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil {
		sc.WorkerHost = id
	}
	return err
}
