package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// This file is the one way in for everything a person can ask the service to do.
// The rules that decide whether the request may go ahead are applied here and
// behind here, never in the code that received the request:
//
//   - the role: each method names the action it is and checks the actor's role
//     against it (Retry against the job it retries, whose kind and action decide
//     what a retry is);
//   - the production gate: the approval that covers the action is looked for,
//     and spent, inside the methods this file calls (require, admit, CheckRetry),
//     against the objects themselves and not against what the request says;
//   - the rules of a retry, rollback or redeploy: whether a job may be started
//     again, which delivery a rollback undoes, and under what approval.
//
// The implementations are unexported (do...), so a handler cannot reach them,
// and a method is added to Acting or it does not exist for a handler. Two tests
// keep it so: TestEveryActionChecksTheRoleItNames in this package, and the
// archtest rule that no handler of the HTTP API calls anything but Acting for a
// change.

// Actor is who asks: the identifier recorded in the audit log, and the role that
// decides what is allowed.
type Actor struct {
	ID    string
	Role  authz.Role
	Teams []store.TeamGrant
}

// Acting is the service as one actor may use it.
type Acting struct {
	s   *Service
	who Actor
}

// As returns the service as the actor may use it.
func (s *Service) As(who Actor) Acting { return Acting{s: s, who: who} }

func (a Acting) allow(action authz.Action) error {
	if !authz.Allow(a.who.Role, action) {
		return authz.ErrRole
	}
	return nil
}

// allowWork refuses new outbound writes while restoring. Read-only previews
// stay available so administrators can compare live inventory with the snapshot.
func (a Acting) allowWork(ctx context.Context, action authz.Action) error {
	if err := a.allow(action); err != nil {
		return err
	}
	return a.s.checkRestore(ctx)
}

func (s *Service) checkUpdateHold() error {
	if held, err := s.UpdatePending(); held || err != nil {
		return fmt.Errorf("%w: platform update holds outbound work", ErrConflict)
	}
	return nil
}

func (s *Service) checkRestore(ctx context.Context) error {
	return s.checkRestoreIn(ctx, s.DB.SQL())
}

// checkRestoreIn is checkRestore read through q, such as the transaction the
// caller already holds.
func (s *Service) checkRestoreIn(ctx context.Context, q store.Querier) error {
	if err := s.checkUpdateHold(); err != nil {
		return err
	}
	paused, err := backup.Quarantined(ctx, q)
	if err == nil && paused {
		return fmt.Errorf("%w: %w", ErrConflict, backup.QuarantineError())
	}
	return err
}

// BackUp takes a database snapshot using the local operator's filesystem access.
func (a Acting) BackUp(ctx context.Context, opt backup.CreateOptions) (backup.Record, error) {
	if err := a.allow(authz.Manage); err != nil {
		return backup.Record{}, err
	}
	return backup.Create(ctx, opt)
}

// Restore installs a verified snapshot using the local operator's filesystem access.
func (a Acting) Restore(ctx context.Context, opt backup.RestoreOptions) (backup.Manifest, error) {
	if err := a.allow(authz.Manage); err != nil {
		return backup.Manifest{}, err
	}
	return backup.Restore(ctx, opt)
}

// AcknowledgeRestore releases quarantine after inventory review and any required revocation reconciliation.
func (a Acting) AcknowledgeRestore(ctx context.Context, inventoryReviewed, revocationsReconciled bool) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if !inventoryReviewed {
		return invalid("confirm that all target inventories and served certificates were reviewed before releasing restore quarantine")
	}
	err := backup.Acknowledge(ctx, a.s.DB, a.s.Audit, a.who.ID, revocationsReconciled)
	if errors.Is(err, backup.ErrRevocationsNotReconciled) {
		return invalid("%s", backup.ErrRevocationsNotReconciled)
	}
	return err
}

// ---- certificates ----

// Issue requests a first certificate, or one to replace an expired version.
func (a Acting) Issue(ctx context.Context, certificateID string) (engine.Job, bool, error) {
	ctx, err := a.allowCertificateOrder(ctx, authz.Issue, certificateID)
	if err != nil {
		return engine.Job{}, false, err
	}
	return a.s.doIssue(ctx, a.who.ID, certificateID)
}

// ForceRenew orders a new certificate although a valid one exists.
func (a Acting) ForceRenew(ctx context.Context, certificateID, requestKey string) (engine.Job, bool, error) {
	return a.Reissue(ctx, certificateID, requestKey, ReissueChoice{})
}

type ReissueChoice struct {
	Delivery   string `json:"delivery"`
	ApprovalID string `json:"approvalId"`
	// item is the item of a CA reissue that the approval was given for.
	item string
	// yields says that the order lets all other work of the server go first.
	yields bool
	// change is what the order changes about its certificate.
	change store.CertificateChange
}

func (a Acting) Reissue(ctx context.Context, certificateID, requestKey string, choice ReissueChoice) (engine.Job, bool, error) {
	if choice.Delivery == approval.ReissueAfter && !authz.Allow(a.who.Role, authz.ForceRenew) {
		return engine.Job{}, false, authz.ErrRole
	}
	ctx, err := a.allowCertificateOrder(ctx, authz.ForceRenew, certificateID)
	if err != nil {
		return engine.Job{}, false, err
	}
	if (choice.Delivery != "" && choice.Delivery != approval.ReissueAfter && choice.Delivery != approval.ReissueLater) ||
		(choice.Delivery == approval.ReissueAfter) != (choice.ApprovalID != "") {
		return engine.Job{}, false, invalid("choose reissue only or supply the combined reissue approval")
	}
	return a.s.doForceRenew(ctx, a.who.ID, certificateID, requestKey, choice, func(tx *sql.Tx, job string) error {
		hold, err := a.s.RenewalHold(ctx, tx, certificateID, job)
		if err == nil && hold != "" {
			err = conflictf("%s", hold)
		}
		return err
	})
}

// CreateCertificate creates a certificate entry.
func (a Acting) CreateCertificate(ctx context.Context, in CertificateInput) (store.Certificate, error) {
	// Team-scoped creation still requires the team's DNS profile grants.
	if in.ACMEPreauthorizedOnly || in.RequestID != "" || in.RegistrationOnly {
		if err := a.allow(authz.Manage); err != nil {
			return store.Certificate{}, err
		}
	}
	scope := authz.Scope{Global: a.who.Role, Teams: a.who.Teams}
	team, err := scope.Authorize(authz.Manage, in.OwnerTeamID)
	if err != nil {
		return store.Certificate{}, err
	}
	return a.s.doCreateCertificate(ctx, a.who.ID, team, in)
}

// ---- discovery ----

func (a Acting) DiscoverySources(ctx context.Context) ([]discovery.Source, DiscoveryNetworks, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, DiscoveryNetworks{}, err
	}
	s := a.s.Discovery
	out, err := s.Sources(ctx)
	if err != nil {
		return nil, DiscoveryNetworks{}, err
	}
	policy, err := s.NetworkPolicy(ctx, s.DB.SQL())
	if err != nil {
		return nil, DiscoveryNetworks{}, err
	}
	return out, a.networkView(policy), nil
}

func (a Acting) DiscoveryScanJobs(ctx context.Context) ([]discovery.ScanJob, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Discovery.ScanJobs(ctx)
}

func (a Acting) DeleteDiscoveryScan(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.Discovery.DeleteScanJob(ctx, a.who.ID, id)
}

func (a Acting) SaveDiscoveryScan(ctx context.Context, id string, in discovery.ScanInput) (discovery.ScanJob, error) {
	if err := a.allow(authz.Manage); err != nil {
		return discovery.ScanJob{}, err
	}
	out, err := a.s.Discovery.SaveScanJob(ctx, a.who.ID, id, in)
	return out, discoveryInputError(err)
}

func (a Acting) RunDiscoveryScan(ctx context.Context, id, key string) (engine.Job, error) {
	if err := a.allowWork(ctx, authz.Deploy); err != nil {
		return engine.Job{}, err
	}
	return a.s.Discovery.RunScan(ctx, a.who.ID, id, key)
}

func (a Acting) DiscoveryScanRun(ctx context.Context, id string) (engine.Job, []discovery.EndpointResult, error) {
	if err := a.allow(authz.Read); err != nil {
		return engine.Job{}, nil, err
	}
	return a.s.Discovery.ScanRun(ctx, id)
}

func (a Acting) DiscoverySummary(ctx context.Context) (discovery.Summary, error) {
	if err := a.allow(authz.Read); err != nil {
		return discovery.Summary{}, err
	}
	return a.s.Discovery.Summary(ctx)
}

func (a Acting) DiscoverySightings(ctx context.Context, filter discovery.SightingFilter) ([]discovery.Sighting, bool, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, false, err
	}
	return a.s.Discovery.Sightings(ctx, filter)
}

func (a Acting) DiscoverySightingPage(ctx context.Context, filter discovery.SightingFilter, ask listing.Query) (discovery.SightingPage, error) {
	if err := a.allow(authz.Read); err != nil {
		return discovery.SightingPage{}, err
	}
	return a.s.Discovery.SightingPage(ctx, filter, ask)
}

func (a Acting) DiscoverySighting(ctx context.Context, id string) (discovery.Sighting, error) {
	if err := a.allow(authz.Read); err != nil {
		return discovery.Sighting{}, err
	}
	return a.s.Discovery.Sighting(ctx, id)
}

func (a Acting) DiscoveryManaged(ctx context.Context) ([]discovery.Managed, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Discovery.Managed(ctx)
}

func (a Acting) DiscoveryPolicy(ctx context.Context) (int, error) {
	if err := a.allow(authz.Read); err != nil {
		return 0, err
	}
	return a.s.Discovery.Policy(ctx)
}

func (a Acting) SetDiscoveryPolicy(ctx context.Context, days int) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return discoveryInputError(a.s.Discovery.SetPolicy(ctx, a.who.ID, days))
}

func (a Acting) SaveCTSource(ctx context.Context, id string, in discovery.CTSourceInput) (discovery.CTSource, error) {
	if err := a.allow(authz.Manage); err != nil {
		return discovery.CTSource{}, err
	}
	out, err := a.s.Discovery.SaveCTSource(ctx, a.who.ID, id, in)
	return out, discoveryInputError(err)
}

func (a Acting) CTWatches(ctx context.Context) ([]discovery.CTWatch, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Discovery.CTWatches(ctx)
}

func (a Acting) CTFindings(ctx context.Context, id string) ([]discovery.CTFinding, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Discovery.CTFindings(ctx, id)
}

func (a Acting) AcknowledgeCT(ctx context.Context, watch, sighting, note string, undo bool) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return discoveryInputError(a.s.Discovery.AcknowledgeCT(ctx, a.who.ID, watch, sighting, note, undo))
}

func (a Acting) AcknowledgeSelectedCT(ctx context.Context, watch, sighting, note, expectedFingerprint string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	err := a.s.Discovery.AcknowledgeSelectedCT(ctx, a.who.ID, watch, sighting, note, expectedFingerprint)
	if errors.Is(err, store.ErrConflict) {
		return fmt.Errorf("%w: review the current CT issuance before acknowledging it", ErrConflict)
	}
	return discoveryInputError(err)
}

func (a Acting) DeleteCTWatch(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.Discovery.DeleteCTWatch(ctx, a.who.ID, id)
}

func (a Acting) SaveCTWatch(ctx context.Context, id string, in discovery.CTWatchInput) (discovery.CTWatch, error) {
	if err := a.allow(authz.Manage); err != nil {
		return discovery.CTWatch{}, err
	}
	out, err := a.s.Discovery.SaveCTWatch(ctx, a.who.ID, id, in)
	return out, discoveryInputError(err)
}

func (a Acting) PollCT(ctx context.Context, id, key string) (engine.Job, error) {
	if err := a.allowWork(ctx, authz.Deploy); err != nil {
		return engine.Job{}, err
	}
	return a.s.Discovery.PollCT(ctx, a.who.ID, id, key)
}

func (a Acting) ClaimDiscovery(ctx context.Context, id string, in DiscoveryClaimInput) (discovery.Claim, error) {
	if err := a.allow(authz.Manage); err != nil {
		return discovery.Claim{}, err
	}
	return a.s.doClaimDiscovery(ctx, a.who.ID, id, in)
}

// RemoveDiscoveryDraft drops the delivery that a claim proposes.
func (a Acting) RemoveDiscoveryDraft(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.doRemoveDiscoveryDraft(ctx, a.who.ID, id)
}

func (a Acting) ImportDiscoveryKey(ctx context.Context, id string, in DiscoveryImportInput) (ImportedVersion, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return ImportedVersion{}, err
	}
	return a.s.doImportDiscovery(ctx, a.who.ID, id, in)
}

// ---- deliveries ----

// Redeploy delivers an existing, still valid version.
func (a Acting) Redeploy(ctx context.Context, versionID, consumerID, requestKey string) (store.Deployment, engine.Job, bool, error) {
	return a.RedeployAcknowledged(ctx, versionID, consumerID, requestKey, nil, nil)
}

// RedeployReview is an optional precondition, never a grant of access.
type RedeployReview struct {
	BindingSwitch        bool     `json:"bindingSwitch,omitempty"`
	VersionID            string   `json:"versionId"`
	PreviousDeploymentID string   `json:"previousDeploymentId"`
	Bindings             []string `json:"bindings"`
}

// RedeployAcknowledged accepts the per-binding rollback receipts from preview.
func (a Acting) RedeployAcknowledged(ctx context.Context, versionID, consumerID, requestKey string, acknowledgements map[string]string, review *RedeployReview) (store.Deployment, engine.Job, bool, error) {
	ctx, err := a.allowVersionWork(ctx, authz.Deploy, versionID, consumerID)
	if err != nil {
		return store.Deployment{}, engine.Job{}, false, err
	}
	return a.s.doRedeploy(ctx, a.who.ID, versionID, consumerID, requestKey, acknowledgements, review)
}

// ImportOnly puts a version on a consumer and selects it nowhere. It sends the
// private key to the device without pairing a place, so it is an administrator
// action, here and when it is retried.
func (a Acting) ImportOnly(ctx context.Context, versionID, consumerID, requestKey string) (store.Deployment, engine.Job, bool, error) {
	ctx, err := a.allowVersionWork(ctx, authz.Manage, versionID, consumerID)
	if err != nil {
		return store.Deployment{}, engine.Job{}, false, err
	}
	return a.s.doImportOnly(ctx, a.who.ID, versionID, consumerID, requestKey)
}

// Rollback restores what the newest delivery of a binding's certificate replaced.
func (a Acting) Rollback(ctx context.Context, consumerID, bindingID string) (store.Deployment, engine.Job, bool, error) {
	ctx, err := a.allowOwnedWork(ctx, authz.Rollback, owned("consumer", consumerID), owned("binding", bindingID))
	if err != nil {
		return store.Deployment{}, engine.Job{}, false, err
	}
	return a.s.doRollback(ctx, a.who.ID, consumerID, bindingID)
}

// Preview reads what a delivery would change on the device.
func (a Acting) Preview(ctx context.Context, consumerID, versionID string) (deploy.Preview, error) {
	ctx, err := a.allowVersion(ctx, authz.Deploy, versionID, consumerID)
	if err != nil {
		return deploy.Preview{}, err
	}
	preview, err := a.s.Deployer.Preview(ctx, a.who.ID, consumerID, versionID)
	return preview, serviceApplyConflict(err)
}

// RetryOptions supplies the reviewed destinations of a stopped delivery or
// the operator's decision about a service restart.
type RetryOptions struct {
	Resolution           *deploy.ApplyResolution
	ReviewedBindings     []string
	RecoveryConnectionID string

	automatic *Redelivery // the scheduler's own decision, made again in the transaction
	repair    *repairStep // one of several that a repair continues together
}

// Retry resumes a failed or parked job. What a retry is follows from the job:
// the retry of a forced renewal is a forced renewal, of a rollback a rollback,
// of an import an administrator action. The role is checked against that, so
// that no route to a retry can leave it out.
func (a Acting) Retry(ctx context.Context, jobID string, options ...RetryOptions) (engine.Job, error) {
	var in RetryOptions
	if len(options) == 1 {
		in = options[0]
	} else if len(options) > 1 {
		return engine.Job{}, invalid("one retry decision is allowed")
	}
	return a.s.doRetry(ctx, a.who.ID, a.teamScope(), jobID, in)
}

// ---- objects and settings ----

// CreateCAProfile creates a CA profile.
func (a Acting) CreateCAProfile(ctx context.Context, in CAProfileInput) (store.CAProfile, error) {
	if err := a.allow(authz.Manage); err != nil {
		return store.CAProfile{}, err
	}
	return a.s.doCreateCAProfile(ctx, a.who.ID, in)
}

// ResetCAProfile clears the abandoned-order bookkeeping of a CA profile.
func (a Acting) ResetCAProfile(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.doResetCAProfile(ctx, a.who.ID, id)
}

// SetCAProfileEAB replaces the External Account Binding credential of a CA
// profile that has no account yet.
func (a Acting) SetCAProfileEAB(ctx context.Context, id, kid string, key vault.Secret) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.doSetCAProfileEAB(ctx, a.who.ID, id, kid, key)
}

type CACatalogueInfo struct {
	Entries           cacatalogue.Catalogue
	PublicationOrigin *string
}

// CACatalogue returns the known CAs and, for administrators, the publication origin used by VERNIMP CAs.
func (a Acting) CACatalogue() (CACatalogueInfo, error) {
	if err := a.allow(authz.Read); err != nil {
		return CACatalogueInfo{}, err
	}
	info := CACatalogueInfo{Entries: a.s.Issuer.CACatalogue()}
	if a.allow(authz.Manage) == nil {
		origin := ""
		if ca := a.s.IssuingCA; ca != nil {
			origin = ca.PublicationOrigin
		}
		info.PublicationOrigin = &origin
	}
	return info, nil
}

// CreateDNSProfile creates a DNS profile.
func (a Acting) CreateDNSProfile(ctx context.Context, in DNSProfileInput) (store.DNSProfile, error) {
	if err := a.allow(authz.Manage); err != nil {
		return store.DNSProfile{}, err
	}
	return a.s.doCreateDNSProfile(ctx, a.who.ID, in)
}

// SetDNSCredential replaces the credential of a DNS profile.
func (a Acting) SetDNSCredential(ctx context.Context, id string, credential Credential, revision *string) (string, error) {
	if err := a.allow(authz.Manage); err != nil {
		return "", err
	}
	return a.s.doSetDNSCredential(ctx, a.who.ID, id, credential, revision)
}

// TestDNSProfile writes and removes a test record through a DNS profile.
func (a Acting) TestDNSProfile(ctx context.Context, id, zone string) (DNSTestResult, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return DNSTestResult{}, err
	}
	return a.s.doTestDNSProfile(ctx, a.who.ID, id, zone)
}

// CreateConnectionProfile creates a connection profile.
func (a Acting) CreateConnectionProfile(ctx context.Context, in ConnectionProfileInput) (store.ConnectionProfile, error) {
	if err := a.allow(authz.Manage); err != nil {
		return store.ConnectionProfile{}, err
	}
	return a.s.doCreateConnectionProfile(ctx, a.who.ID, in)
}

// SetConnectionCredential replaces a device token.
func (a Acting) SetConnectionCredential(ctx context.Context, id string, token Credential) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.doSetConnectionCredential(ctx, a.who.ID, id, token)
}

// ConnectionInventory reads and records contact with a fixed-host target.
func (a Acting) ConnectionInventory(ctx context.Context, id string) (adapters.Inventory, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return adapters.Inventory{}, err
	}
	return a.s.doConnectionInventory(ctx, a.who.ID, id)
}

// PrepareConnectionCertificate creates a replacement without changing the active key.
func (a Acting) PrepareConnectionCertificate(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.doPrepareConnectionCertificate(ctx, a.who.ID, id)
}

// ActivateConnectionCertificate selects a prepared credential after a fresh sign-in.
func (a Acting) ActivateConnectionCertificate(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.doVerifyConnectionCertificate(ctx, a.who.ID, id, true)
}

// TestConnectionCertificate reads the authenticated identity once, also with a
// credential that was rejected. Success clears the rejection.
func (a Acting) TestConnectionCertificate(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.testConnection(ctx, a.who.ID, id)
}

// DiscardConnectionCertificate removes only the prepared key and certificate.
func (a Acting) DiscardConnectionCertificate(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.doDiscardConnectionCertificate(ctx, a.who.ID, id)
}

// ReplaceConnectionPins replaces the pins a connection profile accepts.
func (a Acting) ReplaceConnectionPins(ctx context.Context, id string, pins []string) (ConnectionPins, error) {
	if err := a.allow(authz.Manage); err != nil {
		return ConnectionPins{}, err
	}
	return a.s.doReplaceConnectionPins(ctx, a.who.ID, id, pins)
}

// ReplaceConnectionTrustedRoots replaces the CA certificates a connection
// profile accepts, once the device was reached with them.
func (a Acting) ReplaceConnectionTrustedRoots(ctx context.Context, id, rootsPEM string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.doReplaceConnectionTrustedRoots(ctx, a.who.ID, id, rootsPEM)
}

// ReviewTrustedRoots reads CA certificates before they are saved. It contacts
// nothing and changes nothing.
func (a Acting) ReviewTrustedRoots(ctx context.Context, id, rootsPEM string) ([]TrustedCertificate, error) {
	if err := a.allow(authz.Manage); err != nil {
		return nil, err
	}
	if _, err := a.s.trustedRootsProfile(ctx, a.s.DB.SQL(), id); err != nil {
		return nil, err
	}
	certs, err := parseTrustedRoots(rootsPEM)
	return trustedCertificates(certs), err
}

// CreateConsumer creates a consumer.
func (a Acting) CreateConsumer(ctx context.Context, in ConsumerInput) (store.Consumer, error) {
	team, err := a.teamScope().Authorize(authz.Manage, in.OwnerTeamID)
	if err != nil {
		return store.Consumer{}, err
	}
	return a.s.doCreateConsumer(ctx, a.who.ID, team, in)
}

// CreateBinding pairs a certificate with one place on a consumer.
func (a Acting) CreateBinding(ctx context.Context, in BindingInput) (store.Binding, error) {
	if in.RequestID != "" {
		if err := a.allow(authz.Manage); err != nil {
			return store.Binding{}, err
		}
	}
	ctx, err := a.allowOwned(ctx, authz.Manage, owned("consumer", in.ConsumerID), owned("certificate", in.CertificateID))
	if err != nil {
		return store.Binding{}, err
	}
	return a.s.doCreateBinding(ctx, a.who.ID, in)
}

// SetBindingEndpoints replaces where a binding is verified on the wire. It is
// held, like a probe, while a restore or a platform update holds outbound work.
func (a Acting) SetBindingEndpoints(ctx context.Context, consumerID, bindingID string, endpoints []store.Endpoint, revision *string) error {
	ctx, err := a.allowOwnedWork(ctx, authz.Manage, owned("consumer", consumerID), owned("binding", bindingID))
	if err != nil {
		return err
	}
	return a.s.doSetBindingEndpoints(ctx, a.who.ID, consumerID, bindingID, endpoints, revision)
}

// RemoveBinding ends a pairing. It writes nothing to the target.
func (a Acting) RemoveBinding(ctx context.Context, consumerID, bindingID string) error {
	ctx, err := a.allowOwnedWork(ctx, authz.Manage, owned("consumer", consumerID), owned("binding", bindingID))
	if err != nil {
		return err
	}
	return a.s.doRemoveBinding(ctx, a.who.ID, consumerID, bindingID)
}

// ProbeBinding probes the endpoints of a binding now. It writes nothing to the
// target.
func (a Acting) ProbeBinding(ctx context.Context, consumerID, bindingID string) (deploy.BindingProbe, error) {
	ctx, err := a.allowOwnedWork(ctx, authz.Deploy, owned("consumer", consumerID), owned("binding", bindingID))
	if err != nil {
		return deploy.BindingProbe{}, err
	}
	return a.s.doProbeBinding(ctx, a.who.ID, consumerID, bindingID)
}

// SetPaused pauses or resumes a certificate or a consumer.
func (a Acting) SetPaused(ctx context.Context, objectType, id string, paused bool) error {
	ctx, err := a.allowOwned(ctx, authz.Manage, owned(objectType, id))
	if err != nil {
		return err
	}
	if !paused {
		if err := a.s.checkRestore(ctx); err != nil {
			return err
		}
		if objectType == "certificate" {
			source, err := acmeserver.CertificateSource(ctx, a.s.DB.SQL(), id)
			if err != nil {
				return err
			}
			if source.Source != "" {
				return conflictf("renewal is managed by the ACME, SCEP or EST client or the CSR requester")
			}
		}
	}
	return a.s.doSetPaused(ctx, a.who.ID, objectType, id, paused)
}

// SetPolicy replaces the behaviour of renewals and rollbacks.
func (a Acting) SetPolicy(ctx context.Context, change func(*store.Policy) error) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.doSetPolicy(ctx, a.who.ID, change)
}

// CreateApproval gives an approval.
func (a Acting) CreateApproval(ctx context.Context, in approval.CreateInput) (approval.Approval, error) {
	if err := a.allow(authz.Manage); err != nil {
		return approval.Approval{}, err
	}
	return a.s.doCreateApproval(ctx, a.who.ID, in)
}

// RevokeApproval revokes an approval.
func (a Acting) RevokeApproval(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.doRevokeApproval(ctx, a.who.ID, id)
}

// ConfirmStandingApproval re-confirms the existing standing grant's scope.
func (a Acting) ConfirmStandingApproval(ctx context.Context, expected approval.StandingConfirmation) (approval.Approval, error) {
	if err := a.allow(authz.Manage); err != nil {
		return approval.Approval{}, err
	}
	return a.s.Approvals.ConfirmStanding(ctx, a.who.ID, expected)
}

// OwnAccessChanged brings the approver warnings in line after the acting
// person's own role here changed. It follows a change made on the platform and
// grants nothing, so it needs no role.
func (a Acting) OwnAccessChanged(ctx context.Context, tx *sql.Tx) error {
	if a.s.Approvals == nil {
		return nil
	}
	_, err := a.s.Approvals.ApproverChanged(ctx, tx, a.who.ID, a.who.ID, false)
	return err
}

// ApproverChanged applies, inside the transaction that disables or enables a
// user, what follows for the approvals that user gave.
func (a Acting) ApproverChanged(ctx context.Context, tx *sql.Tx, userID string, disabled bool) (approval.Given, error) {
	if err := a.allow(authz.Manage); err != nil {
		return approval.Given{}, err
	}
	return a.s.Approvals.ApproverChanged(ctx, tx, a.who.ID, userID, disabled)
}

// ApprovalsGivenBy lists what is still in force of what one user gave.
func (a Acting) ApprovalsGivenBy(ctx context.Context, userID string) (approval.Given, error) {
	if err := a.allow(authz.Manage); err != nil {
		return approval.Given{}, err
	}
	return a.s.Approvals.GivenBy(ctx, a.s.DB.SQL(), userID)
}
