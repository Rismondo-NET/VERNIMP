// Package workerchan implements the durable, host-scoped worker channel.
package workerchan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const (
	CodeValidity  = 10 * time.Minute
	ClaimValidity = 24 * time.Hour
	RenewWindow   = 20 * 24 * time.Hour
	// IdentityNotice is when an identity that was not renewed is reported.
	IdentityNotice = 10 * 24 * time.Hour
)

var (
	ErrInvalid   = errors.New("invalid worker request")
	ErrAuth      = errors.New("worker authentication required")
	ErrSuspended = errors.New("the worker waits for an administrator")
	ErrSource    = errors.New("worker source address is not approved")
	ErrConflict  = errors.New("worker state does not allow this action")
	// ErrAdoption: the network of the host no longer leads to this tenant alone.
	ErrAdoption    = errors.New("this host cannot be adopted without a code")
	ErrLease       = errors.New("operation lease is not available")
	ErrUnavailable = errors.New("worker channel is unavailable")
)

type Channel struct {
	routes          *cellRoutes
	DisableAdoption bool
	// DisableUnassignedAdoption refuses code-free requests from source
	// addresses outside every configured environment. Adoption from a known
	// environment is unaffected.
	DisableUnassignedAdoption bool
	// Started is when this server began to listen for agents. Nothing before
	// it counts as silence of an agent.
	Started time.Time
	// Hold is how long PollHeld lets an agent wait. Zero, as in tests with a
	// clock that stands still, answers at once.
	Hold          time.Duration
	DB            *store.DB
	Clock         clock.Clock
	Audit         *audit.Writer
	Keys          *keystore.Keystore
	CA            *internalca.Authority
	Approvals     *approval.Service
	AgentReleases agentrelease.Catalog
	CheckAddress  func(environment, address string) error
	// CheckSource is the one rule for an enrolled host's source address
	// (lifecycle.Service.WorkerSourceAllowed): the environment's device
	// policy, where a reviewed address of an unassigned adoption stands in
	// only for the missing network list (netguard.Policy.CheckReviewed). When
	// it is nil the channel applies CheckAddress alone and refuses a reviewed
	// address, whose other rules it cannot evaluate.
	CheckSource    func(environment, address, reviewed string) error
	CheckDNSHost   func(provider string, credential vault.Secret, hostID string) bool
	CheckDNSPolicy func(store.DNSProfile) error
	// AgentWindow says why a job has to wait before the host may take its next
	// operation, nil if it need not. It is asked while the offer stands and again
	// for the lease.
	AgentWindow func(ctx context.Context, tx *sql.Tx, jobID string, o Operation) (wait, err error)
}

type Host struct {
	DisplayName      string `json:"display_name,omitempty"`
	EnrollmentMethod string `json:"enrollmentMethod,omitempty"`
	// Unassigned marks an adoption request from an address in no configured
	// environment. Its Environment is empty until an administrator adopts it,
	// or until one environment lists the address (Channel.Placed).
	Unassigned bool `json:"unassigned,omitempty"`
	// ReviewedAddress is set for a host adopted from such an address: the one
	// source address an administrator reviewed for this host and no other.
	ReviewedAddress string `json:"reviewedAddress,omitempty"`
	// MatchCode is the short form of Fingerprint that the agent shows for a
	// visual comparison. The full fingerprint remains the identity.
	MatchCode             string                  `json:"matchCode,omitempty"`
	BulkCodeName          string                  `json:"bulkCodeName,omitempty"`
	ID                    string                  `json:"id"`
	Hostname              string                  `json:"hostname"`
	Address               string                  `json:"address"`
	Environment           string                  `json:"environment"`
	Fingerprint           string                  `json:"fingerprint"`
	State                 string                  `json:"state"`
	Mode                  string                  `json:"mode"`
	LegacyLocalMode       string                  `json:"legacy_local_mode,omitempty"`
	AgentUpdatePolicy     string                  `json:"agent_update_policy"`
	UpdatePolicySource    string                  `json:"agent_update_policy_source,omitempty"`
	AgentUpdateSupported  bool                    `json:"agent_update_supported"`
	Created               time.Time               `json:"created"`
	LastSeen              time.Time               `json:"last_seen,omitzero"`
	AgentVersion          string                  `json:"agent_version"`
	WindowsRoles          string                  `json:"windows_roles,omitempty"`
	WindowsRoleReport     string                  `json:"windows_role_report,omitempty"`
	WindowsPayloadVersion string                  `json:"windows_payload_version,omitempty"`
	ADCSPermission        string                  `json:"adcs_permission,omitempty"`
	NotAfter              time.Time               `json:"not_after,omitzero"`
	ConnectionID          string                  `json:"connection_profile_id,omitempty"`
	StateReason           string                  `json:"state_reason,omitempty"`
	LastRenewed           time.Time               `json:"last_renewed,omitzero"`
	Linux                 *linuxbinding.HostScope `json:"linux,omitempty"`
	// AgentRoot is what the agent said about its tenant's root (see
	// ValidAgentRoot), or AgentRootOwn.
	AgentRoot string `json:"-"`
	// TrustRoots is what the agent said about changing trusted roots.
	TrustRoots string `json:"-"`
	// LocalKeys says that the agent can make the key of a certificate itself.
	LocalKeys bool `json:"-"`
	// ClockOff is how far the host's clock is from this server's, when it is
	// more than identities allow for. A host behind has a negative one.
	ClockOff                     time.Duration `json:"-"`
	identityOpen, identityCopied time.Time
}

// BindingPlatform returns only the OS established by an authenticated poll.
// Original Windows workers have a version but never report a Linux scope.
func (h Host) BindingPlatform() string {
	return bindingPlatform(h.AgentVersion, h.Linux != nil)
}

// ReadyForDelivery requires an authenticated platform report. An enrollment
// receipt by itself says nothing about the host's operating system.
func (h Host) ReadyForDelivery(platform string, now time.Time) bool {
	return h.State == "active" && h.Mode == ModeDeliver && h.ConnectionID != "" &&
		now.Before(h.NotAfter) && platform != "" && h.BindingPlatform() == platform
}

func bindingPlatform(version string, linux bool) string {
	if linux {
		return "linux"
	}
	if version != "" {
		return "windows"
	}
	return ""
}

// ConnectionPlatform does not expose a worker identity or local deployment scope.
func ConnectionPlatform(ctx context.Context, q store.Querier, connectionID string) (string, error) {
	var version string
	var hasLinux bool
	err := q.QueryRowContext(ctx, `SELECT agent_version, linux_scope<>'' FROM worker_hosts WHERE connection_id=?`, connectionID).Scan(&version, &hasLinux)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return bindingPlatform(version, hasLinux), err
}

// AgentPlatform is empty for the original Windows worker protocol.
func (h Host) AgentPlatform() string {
	if h.Linux != nil {
		return "linux-" + h.Linux.Arch
	}
	return ""
}

type identity struct {
	Host
	csr, certificate       []byte
	serial, previousSerial string
}

const hostCols = `id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,agent_version,expires_ms,COALESCE(connection_id,''),csr,certificate,serial,previous_serial,suspension_reason,last_renewed_ms,mode,legacy_local_mode,
	` + store.WorkerAgentUpdatePolicySQL + `,
	CASE WHEN environment<>'production' THEN '' WHEN production_agent_update_override='' THEN 'default' ELSE 'override' END,agent_update_supported,linux_scope,windows_payload_version,
	enrollment_method,COALESCE((SELECT name FROM worker_bulk_codes WHERE id=worker_hosts.bulk_code_id),''),environment_unassigned,reviewed_address,windows_roles,windows_role_report,display_name,adcs_permission,agent_root,identity_open_ms,identity_copied_ms,clock_off_ms,trust_roots,local_keys`

func scanIdentity(row interface{ Scan(...any) error }) (identity, error) {
	var h identity
	var created, seen, expires, renewed, open, copied, off int64
	var linux string
	err := row.Scan(&h.ID, &h.Hostname, &h.Address, &h.Environment, &h.Fingerprint, &h.State, &created, &seen,
		&h.AgentVersion, &expires, &h.ConnectionID, &h.csr, &h.certificate, &h.serial, &h.previousSerial, &h.StateReason, &renewed, &h.Mode, &h.LegacyLocalMode,
		&h.AgentUpdatePolicy, &h.UpdatePolicySource, &h.AgentUpdateSupported, &linux, &h.WindowsPayloadVersion, &h.EnrollmentMethod, &h.BulkCodeName, &h.Unassigned, &h.ReviewedAddress, &h.WindowsRoles, &h.WindowsRoleReport, &h.DisplayName, &h.ADCSPermission, &h.AgentRoot, &open, &copied, &off, &h.TrustRoots, &h.LocalKeys)
	if errors.Is(err, sql.ErrNoRows) {
		return h, store.ErrNotFound
	}
	if err == nil && linux != "" {
		var scope linuxbinding.HostScope
		if json.Unmarshal([]byte(linux), &scope) != nil || !scope.Valid() {
			return h, ErrUnavailable
		}
		h.Linux = &scope
	}
	h.Created = store.T(created)
	h.MatchCode = MatchCode(h.Fingerprint)
	if h.Unassigned {
		// The stored placeholder is never an environment the host belongs to.
		h.Environment = ""
	}
	if seen != 0 {
		h.LastSeen = store.T(seen)
	}
	if expires != 0 {
		h.NotAfter = store.T(expires)
	}
	if renewed != 0 {
		h.LastRenewed = store.T(renewed)
	}
	if open != 0 {
		h.identityOpen = store.T(open)
	}
	if copied != 0 {
		h.identityCopied = store.T(copied)
	}
	if off := time.Duration(off) * time.Millisecond; off.Abs() > internalca.WorkerBackdate {
		h.ClockOff = off
	}
	if h.State == "active" && h.StateReason != "" {
		h.State = "suspended"
	}
	if h.State == "revoked" {
		h.StateReason = cause.HostRevoked
	}
	return h, err
}

func get(ctx context.Context, q store.Querier, id string) (identity, error) {
	return scanIdentity(q.QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE id=? AND deleted_ms IS NULL`, id))
}

func (c *Channel) OutboundHost(ctx context.Context, connectionID string) (Host, error) {
	h, err := scanIdentity(c.DB.SQL().QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE connection_id=?`, connectionID))
	if err == nil {
		err = h.deliveryStatus(c.Clock.Now())
	}
	return h.Host, err
}

func (h identity) deliveryStatus(now time.Time) error {
	var code string
	switch {
	case h.State == "suspended":
		code = cause.HostSuspended
	case h.State == "revoked":
		code = cause.HostRevoked
	case h.State == "active" && !now.Before(h.NotAfter):
		code = cause.HostIdentityExpired
	case h.State != "active":
		return ErrAuth
	default:
		return nil
	}
	evidence := map[string]any{}
	if code == cause.HostIdentityExpired {
		evidence = h.identityEvidence(now)
	}
	evidence["workerHost"] = h.ID
	return &engine.Parked{Code: code, Evidence: evidence, Reason: cause.Sentence(cause.Cause{Code: code, Evidence: evidence}, false)}
}

func (h identity) active(now time.Time) bool { return h.State == "active" && now.Before(h.NotAfter) }

func (c *Channel) Hosts(ctx context.Context) ([]Host, error) {
	hosts, err := listHosts(ctx, c.DB.SQL())
	for i := range hosts {
		hosts[i] = c.Placed(hosts[i])
	}
	return hosts, err
}

// Placed gives a computer that waits without a code the environment whose
// device addresses list its source address now: the rule of its arrival, on
// today's lists. With no such environment, or several, h stays as recorded.
// Nothing is written; Confirm decides again in its transaction.
func (c *Channel) Placed(h Host) Host {
	if c == nil || h.State != "pending" || h.EnrollmentMethod != "adoption" {
		return h
	}
	if env, err := c.knownEnvironment(h.Address); err == nil && env != "" {
		h.Environment, h.Unassigned = env, false
	}
	return h
}

func listHosts(ctx context.Context, q store.Querier) ([]Host, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE deleted_ms IS NULL ORDER BY hostname,created_ms,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Host{}
	for rows.Next() {
		h, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h.Host)
	}
	return out, rows.Err()
}

func secret() (vault.Secret, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return vault.Secret{}, err
	}
	defer clear(raw[:])
	var encoded [43]byte
	defer clear(encoded[:])
	base64.RawURLEncoding.Encode(encoded[:], raw[:])
	return vault.NewSecret(encoded[:]), nil
}

func digest(s vault.Secret) (string, bool) {
	if s.Len() != 43 {
		return "", false
	}
	var raw [32]byte
	defer clear(raw[:])
	if n, err := base64.RawURLEncoding.Strict().Decode(raw[:], s.Reveal()); err != nil || n != len(raw) {
		return "", false
	}
	u := sha256.Sum256(raw[:])
	return hex.EncodeToString(u[:]), true
}

func spki(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

func (c *Channel) CreateEnrolment(ctx context.Context, actor, hostname, address, environment string) (vault.Secret, time.Time, error) {
	if c.CA == nil {
		return vault.Secret{}, time.Time{}, ErrUnavailable
	}
	if _, err := c.CA.Load(ctx); err != nil {
		return vault.Secret{}, time.Time{}, ErrUnavailable
	}
	code, err := secret()
	if err != nil {
		return vault.Secret{}, time.Time{}, err
	}
	d, _ := digest(code)
	var until time.Time
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := c.Clock.Now()
		if _, err := approval.CheckMCPAdmission(ctx, tx, actor, now); err != nil {
			return err
		}
		until = now.Add(CodeValidity)
		if c.CheckAddress != nil && c.CheckAddress(environment, address) != nil {
			return ErrSource
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM worker_enrolments WHERE expires_ms<=?`, store.Ms(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO worker_enrolments VALUES(?,?,?,?,?)`, d, hostname, address, environment, store.Ms(until)); err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.enrolment_created", ObjectType: "worker_host", ObjectID: hostname,
			Detail: audit.MCPDetail(ctx, map[string]any{"address": address, "environment": environment})})
	})
	if err == nil && c.routes != nil {
		err = c.routes.publish(ctx, key("enrollment_code", d))
	}
	if err != nil {
		code.Zero()
		return vault.Secret{}, time.Time{}, err
	}
	return code, until, nil
}

type Certificate struct {
	ID       string    `json:"id"`
	State    string    `json:"state"`
	DER      []byte    `json:"certificate,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
}

func (c *Channel) Enrol(ctx context.Context, hostname, address string, code, receipt vault.Secret, der []byte) (Certificate, error) {
	d, ok := digest(code)
	if !ok {
		return Certificate{}, ErrAuth
	}
	return c.pending(ctx, hostname, address, d, receipt, der, false)
}

func (c *Channel) RequestAdoption(ctx context.Context, hostname, address string, receipt vault.Secret, der []byte) (Certificate, error) {
	if c.DisableAdoption {
		return Certificate{}, ErrAuth
	}
	return c.pending(ctx, hostname, address, "", receipt, der, true)
}

func (c *Channel) pending(ctx context.Context, hostname, address, d string, receipt vault.Secret, der []byte, adopt bool) (Certificate, error) {
	rd, ok := digest(receipt)
	if !ok || d == rd || !internalca.ValidDNSName(hostname) {
		return Certificate{}, ErrInvalid
	}
	csr, err := internalca.ParseWorkerCSR(der)
	if err != nil {
		return Certificate{}, ErrInvalid
	}
	if r := c.routes; r != nil {
		r.index.pending.Lock()
		defer r.index.pending.Unlock()
		// A receipt is client-selected. Refuse a duplicate before consuming
		// the code, including a receipt held by an offline tenant.
		k := key("enrollment_receipt", rd)
		var used bool
		if !r.available() || (adopt && r.index.Adoption(ctx, address) != r.id) || (!adopt && r.index.enrollmentOwner(ctx, d) != r.id) {
			return Certificate{}, ErrAuth
		}
		if r.index.ca.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_routes WHERE kind=? AND digest=?)`, k.kind, k.digest[:]).Scan(&used) != nil || used {
			return Certificate{}, ErrAuth
		}
	}
	id, fp := store.NewID("wrk"), spki(csr.RawSubjectPublicKeyInfo)
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := c.Clock.Now()
		e, err := c.enrollmentFor(ctx, tx, hostname, address, d, adopt, now)
		if err != nil {
			return err
		}
		if adopt {
			// Unclaimed requests never held a certificate or an active connection.
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET state='revoked',receipt_digest=NULL,csr=X'' WHERE state='pending' AND enrollment_method='adoption' AND created_ms<=?`, store.Ms(now.Add(-ClaimValidity))); err != nil {
				return err
			}
		}
		// Expired/revoked certificates remain unusable. The same machine key
		// may re-enrol, but only a fresh confirmation restores its profile.
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET state='revoked',receipt_digest=NULL,csr=X'',certificate=NULL
			WHERE hostname=? AND fingerprint=? AND ((state='pending' AND created_ms<=?) OR (state='active' AND expires_ms<=?))`,
			hostname, fp, store.Ms(now.Add(-ClaimValidity)), store.Ms(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,receipt_digest,created_ms,csr,enrollment_method,bulk_code_id,environment_unassigned) VALUES(?,?,?,?,?,'pending',?,?,?,?,NULLIF(?,''),?)`, id, hostname, address, e.environment, fp, rd, store.Ms(now), der, e.method, e.bulkID, e.unassigned); err != nil {
			if store.IsUnique(err) {
				return ErrConflict
			}
			return err
		}
		detail := map[string]any{"hostname": hostname, "address": address, "fingerprint": fp, "environment": e.environment}
		if e.unassigned {
			detail["environment"], detail["unassigned"] = "", true
		}
		if e.method != "" {
			detail["enrollment_method"] = e.method
		}
		if e.bulkID != "" {
			detail["bulk_code_id"] = e.bulkID
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: id, Action: "worker.pending", ObjectType: "worker_host", ObjectID: id,
			Detail: detail})
	})
	if err == nil && c.routes != nil {
		err = c.routes.publish(ctx, key("agent_host", id), key("enrollment_receipt", rd))
	}
	return Certificate{ID: id, State: "pending"}, err
}

// Claim answers over the root the agent asked for: own says that it opened the
// connection with the name of its tenant's.
func (c *Channel) Claim(ctx context.Context, address string, own bool, receipt vault.Secret) (Certificate, error) {
	d, ok := digest(receipt)
	if !ok {
		return Certificate{}, ErrAuth
	}
	now := c.Clock.Now()
	h, err := scanIdentity(c.DB.SQL().QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE receipt_digest=? AND created_ms>?`, d, store.Ms(now.Add(-ClaimValidity))))
	if errors.Is(err, store.ErrNotFound) {
		return Certificate{}, ErrAuth
	}
	if err != nil {
		return Certificate{}, err
	}
	if c.routes != nil && (!c.routes.owns(ctx, key("agent_host", h.ID)) || !c.routes.owns(ctx, key("enrollment_receipt", d)) || !c.addressAllowed(h.Host)) {
		return Certificate{}, ErrAuth
	}
	if h.Address != address {
		return Certificate{}, ErrSource
	}
	if h.State == "pending" {
		return Certificate{ID: h.ID, State: h.State}, nil
	}
	if !h.active(now) {
		return Certificate{}, ErrAuth
	}
	if !c.addressAllowed(h.Host) {
		return Certificate{}, ErrSource
	}
	ca, err := c.issuer(ctx, own)
	if err != nil {
		return Certificate{}, err
	}
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if h, err = scanIdentity(tx.QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE receipt_digest=? AND state='active' AND suspension_reason=''`, d)); errors.Is(err, store.ErrNotFound) {
			return ErrAuth
		} else if err != nil {
			return err
		}
		return c.issue(ctx, tx, ca, &h, Peer{serial: h.serial, expires: h.NotAfter})
	})
	return h.answer(), err
}

func (h identity) answer() Certificate {
	return Certificate{ID: h.ID, State: h.State, DER: h.certificate, NotAfter: h.NotAfter}
}

// connectionName is the name of the connection created for a host: the host
// name, numbered when another connection already has it (a host enrolled again
// with a new key, or a connection an operator made under that name). Names are
// unique; ids are not shown in them.
func connectionName(ctx context.Context, q store.Querier, hostname string) (string, error) {
	name := hostname
	for n := 2; ; n++ {
		var taken bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM connection_profiles WHERE name=?)`, name).Scan(&taken); err != nil || !taken {
			return name, err
		}
		name = fmt.Sprintf("%s %d", hostname, n)
	}
}

// Confirm signs and publishes a leaf only in the transaction that records
// approval and creates the connection profile for this exact identity.
//
// assign is the environment an administrator reviewed for an adoption request;
// every other host refuses one. If one environment lists the source address
// now, it decides, and another reviewed one is ErrSource. If none does, assign
// is the choice and is required: that records the reviewed association of this
// host with its one source address, and admit receives the host with Unassigned
// still set, so it can require the approval an unassigned adoption needs.
func (c *Channel) Confirm(ctx context.Context, actor, id, fingerprint, adapter, assign string, admit func(*sql.Tx, Host) error) (Host, error) {
	ca, err := c.CA.Load(ctx)
	if err != nil {
		return Host{}, ErrUnavailable
	}
	var out Host
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		now := c.Clock.Now()
		// The lists may have changed since the request, and since it was shown.
		h.Host = c.Placed(h.Host)
		if c.routes != nil && (!c.routes.owns(ctx, key("agent_host", id)) || !c.addressAllowed(h.Host)) {
			return ErrConflict
		}
		if h.State != "pending" || h.Fingerprint != fingerprint || !now.Before(h.Created.Add(ClaimValidity)) || (h.EnrollmentMethod == "adoption" && c.DisableAdoption) ||
			(h.Unassigned && c.DisableUnassignedAdoption) {
			return ErrConflict
		}
		if h.EnrollmentMethod == "adoption" {
			policy, err := store.GetAccessPolicy(ctx, tx)
			if err != nil {
				return err
			}
			if policy.AdoptionDisabled || (h.Unassigned && policy.UnassignedDisabled) {
				return ErrConflict
			}
			// The networks of the tenants can have changed since the request.
			if c.routes != nil && c.routes.index.Adoption(ctx, h.Address) != c.routes.id {
				return ErrAdoption
			}
		}
		if assign != "" && h.EnrollmentMethod != "adoption" {
			return ErrConflict
		}
		if h.Unassigned {
			if assign != store.EnvLab && assign != store.EnvStaging && assign != store.EnvProduction {
				return ErrInvalid
			}
			// More than one environment lists the address: nobody can choose.
			if env, err := c.knownEnvironment(h.Address); err != nil || env != "" {
				return ErrSource
			}
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET environment=?,environment_unassigned=0,reviewed_address=address WHERE id=? AND state='pending' AND environment_unassigned=1`, assign, id); err != nil {
				return err
			}
			h.Environment, h.ReviewedAddress = assign, h.Address
		} else if h.EnrollmentMethod == "adoption" {
			// The environment follows from the address. One that was reviewed
			// as another is not confirmed.
			if assign != "" && assign != h.Environment || len(c.Environments(h.Address)) > 1 {
				return ErrSource
			}
			// Stored before it is admitted, so the approval gate reads it.
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET environment=?,environment_unassigned=0 WHERE id=? AND state='pending'`, h.Environment, id); err != nil {
				return err
			}
		}
		if err := admit(tx, h.Host); err != nil {
			return err
		}
		h.Unassigned = false
		leaf, err := ca.IssueWorker(h.ID, h.csr, now)
		if err != nil {
			return err
		}
		device := adapter + ":" + h.Hostname + ":" + h.Fingerprint
		p, err := store.ConnectionProfileByIdentity(ctx, tx, device)
		switch {
		case errors.Is(err, store.ErrNotFound):
			name, err := connectionName(ctx, tx, h.Hostname)
			if err != nil {
				return err
			}
			p = store.ConnectionProfile{ID: store.NewID("con"), Name: name, Adapter: adapter,
				Host: h.ID + ".vernimp.invalid", Port: 443, Environment: h.Environment, AllowLoopback: h.Environment == store.EnvLab, Status: store.StatusOK, Created: now, DeviceIdentity: device}
			if err := store.CreateConnectionProfile(ctx, tx, p); err != nil {
				return err
			}
		case err != nil:
			return err
		case p.Environment != h.Environment:
			return ErrConflict
		default:
			var previous string
			if err := tx.QueryRowContext(ctx, `SELECT id FROM worker_hosts WHERE connection_id=? AND state='revoked'`, p.ID).Scan(&previous); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrConflict
				}
				return err
			}
			if err := c.invalidate(ctx, tx, `host_id=?`, previous); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET connection_id=NULL WHERE id=?`, previous); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE worker_hosts SET state='active',certificate=?,serial=?,expires_ms=?,connection_id=? WHERE id=?`,
			leaf.Raw, leaf.SerialNumber.Text(16), store.Ms(leaf.NotAfter), p.ID, id)
		if err != nil {
			return err
		}
		h.State, h.NotAfter, h.ConnectionID = "active", leaf.NotAfter, p.ID
		out = h.Host
		detail := map[string]any{"fingerprint": h.Fingerprint, "connection_profile_id": p.ID}
		if h.EnrollmentMethod == "adoption" {
			detail["environment"] = h.Environment
		}
		if h.ReviewedAddress != "" {
			detail["reviewed_address"] = h.ReviewedAddress
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.confirmed", ObjectType: "worker_host", ObjectID: id, Detail: detail})
	})
	return out, err
}

// Reinstate restores authorization for the same enrolled key and profile, and
// lets a computer with that key fetch a new identity if its own is outdated.
// It does not clear instance quarantine.
func (c *Channel) Reinstate(ctx context.Context, actor, id, fp string, admit func(*sql.Tx, Host) error) (Host, error) {
	var out Host
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		reason, until := c.Trouble(h.Host), c.Clock.Now().Add(IdentityGrace)
		if !slices.Contains([]string{"copied", "restore", "reinstate"}, reason) || h.Fingerprint != fp {
			return ErrConflict
		}
		if err := admit(tx, h.Host); err != nil {
			return err
		}
		// Reinstatement restores authorization for the key, not delivery. What a
		// restored record says about delivery is the backup's, not the
		// operators' of the time since, and an outdated identity can come from
		// another computer; the approval that confirms this host does not name
		// delivery. Delivery is
		// switched on again by an administrator (with the approval production
		// needs), never by reinstating.
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET suspension_reason='',mode=?,identity_open_ms=?,identity_copied_ms=0 WHERE id=?`,
			ModeInspect, store.Ms(until), id); err != nil {
			return err
		}
		for _, condition := range []string{cause.HostSuspended, cause.HostIdentityCopied} {
			if err := c.Audit.CloseAlert(ctx, tx, "worker_host", id, condition); err != nil {
				return err
			}
		}
		previous := h.Mode
		h.State, h.StateReason, h.Mode = "active", "", ModeInspect
		out = h.Host
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.reinstated", ObjectType: "worker_host", ObjectID: id,
			Detail: map[string]any{"fingerprint": fp, "connection_profile_id": h.ConnectionID, "mode": ModeInspect, "restored_mode": previous,
				"reason": reason, "serial": h.serial, "identity_until": until.UTC().Format(time.RFC3339)}})
	})
	return out, err
}

func (c *Channel) Disable(ctx context.Context, actor, id string, reject bool) error {
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		from, verb := "active", "revoked"
		if reject {
			from, verb = "pending", "rejected"
		}
		if h.State != from && (reject || h.State != "suspended") {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET state='revoked',suspension_reason='',receipt_digest=NULL,csr=X'',certificate=NULL WHERE id=?`, id); err != nil {
			return err
		}
		if err := c.invalidate(ctx, tx, `host_id=?`, id); err != nil {
			return err
		}
		var closed []string
		for _, condition := range []string{SilentCondition, LeaseCondition, cause.HostSuspended, cause.HostIdentityExpiring, cause.HostIdentityExpired, cause.HostIdentityCopied, cause.HostIdentityReturned} {
			didClose, err := store.CloseAlert(ctx, tx, "worker_host", id, condition, c.Clock.Now())
			if err != nil {
				return err
			}
			if didClose {
				closed = append(closed, condition)
				if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "alert.closed", ObjectType: "worker_host", ObjectID: id, Detail: map[string]any{"condition": condition, "reason": cause.HostRevoked}}); err != nil {
					return err
				}
			}
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker." + verb, ObjectType: "worker_host", ObjectID: id, Detail: map[string]any{"closed_alerts": closed}})
	})
}

// ErrUpdateSlotHeld means that an update of the host still counts in the
// production rollout. Without the host nobody could find out why.
var ErrUpdateSlotHeld = errors.New("the host holds a production update slot")

// DeleteTx removes a host whose identity is already revoked. History that names
// the host keeps an unlisted row without a connection; nothing can revive it.
// The caller has checked what still depends on the connection.
func (c *Channel) DeleteTx(ctx context.Context, tx *sql.Tx, actor, id string) (Host, error) {
	h, err := get(ctx, tx, id)
	if err != nil {
		return Host{}, err
	}
	if h.State != "revoked" {
		return Host{}, ErrConflict
	}
	var held bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_agent_updates u JOIN worker_hosts h ON h.id=u.host_id
		WHERE h.id=? AND h.environment='production' AND `+productionAgentSlotHeld+`)`, id).Scan(&held); err != nil {
		return Host{}, err
	}
	if held {
		return Host{}, ErrUpdateSlotHeld
	}
	if _, err := c.Audit.CloseRemovedObject(ctx, tx, "worker_host", id, h.Hostname); err != nil {
		return Host{}, err
	}
	for _, q := range []string{
		`UPDATE worker_hosts SET connection_id=NULL,destination_group_id=NULL,bulk_code_id=NULL,enrollment_method='',certificates_in_use='' WHERE id=?`,
		// The roots stay trusted on the computer.
		`DELETE FROM host_roots WHERE host_id=?`,
		// Read results of a machine that is no longer known here. A request
		// keeps the one its proposal was made from.
		`DELETE FROM worker_observations WHERE host_id=? AND operation_id NOT IN (SELECT operation_id FROM device_request_proposals)`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return Host{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM worker_bulk_codes WHERE deleted_ms IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM worker_hosts WHERE bulk_code_id=worker_bulk_codes.id)`); err != nil {
		return Host{}, err
	}
	removed, err := tx.ExecContext(ctx, `DELETE FROM worker_hosts WHERE id=?1
		AND NOT EXISTS (SELECT 1 FROM worker_operations WHERE host_id=?1)
		AND NOT EXISTS (SELECT 1 FROM worker_observations WHERE host_id=?1)
		AND NOT EXISTS (SELECT 1 FROM worker_agent_updates WHERE host_id=?1)
		AND NOT EXISTS (SELECT 1 FROM device_requests WHERE host_id=?1)
		AND NOT EXISTS (SELECT 1 FROM adcs_requests WHERE host_id=?1)
		AND NOT EXISTS (SELECT 1 FROM adcs_profiles WHERE host_id=?1)`, id)
	if err != nil {
		return Host{}, err
	}
	if n, err := removed.RowsAffected(); err != nil {
		return Host{}, err
	} else if n == 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET deleted_ms=? WHERE id=?`, store.Ms(c.Clock.Now()), id); err != nil {
			return Host{}, err
		}
	}
	return h.Host, c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.deleted", ObjectType: "worker_host", ObjectID: id,
		Detail: audit.MCPDetail(ctx, map[string]any{"hostname": h.Hostname})})
}

// Peer is a verified TLS client identity. The channel checks its database state
// within the same transaction as each mutation, including on reused TLS sockets.
type Peer struct {
	id, serial, fingerprint, address string
	expires                          time.Time
	own                              bool // over the tenant's agent root
	outdated                         bool // only the key is proven, for Renew
}

// Authenticate admits an ordinary request over the installation's root.
func (c *Channel) Authenticate(ctx context.Context, cert *x509.Certificate, address string) (Peer, error) {
	return c.authenticate(ctx, cert, address, false, false)
}

// AuthenticateAgent admits a request of an agent. own says that it opened the
// connection with the name of its tenant's root. For renewal the identity may
// be outdated: Renew decides what such a host gets.
func (c *Channel) AuthenticateAgent(ctx context.Context, cert *x509.Certificate, address string, own, renewal bool) (Peer, error) {
	return c.authenticate(ctx, cert, address, own, renewal)
}

func (c *Channel) authenticate(ctx context.Context, cert *x509.Certificate, address string, own, renewal bool) (Peer, error) {
	if cert == nil || c.CA == nil || c.CA.DB == nil {
		return Peer{}, ErrAuth
	}
	var root *internalca.AgentRoot
	if own {
		if root = c.agentRoot(); root == nil {
			return Peer{}, ErrAuth
		}
	}
	if err := verifyWorker(ctx, c.CA, root, cert, c.Clock.Now(), renewal); err != nil {
		return Peer{}, err
	}
	p := Peer{id: cert.Subject.CommonName, serial: cert.SerialNumber.Text(16), fingerprint: spki(cert.RawSubjectPublicKeyInfo), address: address,
		expires: cert.NotAfter, own: own, outdated: renewal}
	check := c.peer
	if renewal {
		check = c.holder
	}
	_, err := check(ctx, c.DB.SQL(), p)
	return p, err
}

// holder is the host whose key the peer has proven, whatever the state of the
// identity it showed.
func (c *Channel) holder(ctx context.Context, q store.Querier, p Peer) (identity, error) {
	if c.routes != nil && !c.routes.owns(ctx, key("agent_host", p.id)) {
		return identity{}, ErrAuth
	}
	h, err := get(ctx, q, p.id)
	if errors.Is(err, store.ErrNotFound) {
		return h, ErrAuth
	}
	if err != nil {
		return h, err
	}
	if (h.State != "active" && h.State != "suspended") || h.Fingerprint != p.fingerprint {
		return h, ErrAuth
	}
	if h.Address != p.address || !c.addressAllowed(h.Host) {
		return h, ErrSource
	}
	return h, nil
}

func (c *Channel) peer(ctx context.Context, q store.Querier, p Peer) (identity, error) {
	h, err := c.holder(ctx, q, p)
	if err != nil && !errors.Is(err, ErrSource) {
		return h, err
	}
	now := c.Clock.Now()
	if p.outdated || !now.Before(h.NotAfter) || !now.Before(p.expires) || (h.serial != p.serial && h.previousSerial != p.serial) {
		return h, ErrAuth
	}
	if err != nil {
		return h, err
	}
	if h.State == "suspended" {
		return h, ErrSuspended
	}
	return h, nil
}

// addressAllowed applies the environment's device policy to a host's source
// address. A host adopted from an unassigned network passes on its reviewed
// association with exactly this address in place of the missing network list
// only: every other rule of its environment still applies (blocked ranges,
// loopback, public addresses for lab), and only while no configured network
// holds the address, which then decides. That rule is CheckSource; without it
// a reviewed address is refused rather than let past the rules the channel
// cannot see.
func (c *Channel) addressAllowed(h Host) bool {
	if c.CheckSource != nil {
		return c.CheckSource(h.Environment, h.Address, h.ReviewedAddress) == nil
	}
	if c.CheckAddress == nil {
		return true
	}
	return c.CheckAddress(h.Environment, h.Address) == nil
}

// knownEnvironment is the one environment whose device networks contain the
// address, or "" for none. More than one is an error.
func (c *Channel) knownEnvironment(address string) (string, error) {
	if c.CheckAddress == nil {
		return "", ErrUnavailable
	}
	switch known := c.Environments(address); len(known) {
	case 0:
		return "", nil
	case 1:
		return known[0], nil
	}
	return "", ErrSource
}

// Environments are those whose device addresses list the address now.
func (c *Channel) Environments(address string) []string {
	var known []string
	for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
		if c.CheckAddress != nil && c.CheckAddress(env, address) == nil {
			known = append(known, env)
		}
	}
	return known
}

// Renew gives the host whose key the peer has proven an identity under the root
// of the connection. An identity that ended up to IdentityGrace ago is enough,
// and so is the one before the last if the last was never used. Anything else
// waits for Reinstate; the computer that shows an identity from before one that
// was already used can be a copy, and is reported. at is the time on the host.
func (c *Channel) Renew(ctx context.Context, p Peer, at time.Time) (Certificate, error) {
	ca, err := c.issuer(ctx, p.own)
	if err != nil {
		return Certificate{}, err
	}
	var out Certificate
	waits := false // what is noted about the host stays noted
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := c.holder(ctx, tx, p)
		if err != nil {
			return err
		}
		now := c.Clock.Now()
		known := p.serial == h.serial || p.serial == h.previousSerial
		if !at.IsZero() { // only an agent that also asks with an ended identity says it
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET clock_off_ms=CASE WHEN ? THEN ? ELSE clock_off_ms END,agent_root=CASE agent_root WHEN '' THEN ? ELSE agent_root END WHERE id=?`,
				known, clockOffMS(at, now), AgentRootReady, h.ID); err != nil {
				return err
			}
		}
		if h.State == "suspended" {
			waits = true
			return nil
		}
		if !now.Before(h.identityOpen) {
			if !known {
				waits = true
				return c.copied(ctx, tx, h.Host)
			}
			if !now.Before(h.NotAfter.Add(IdentityGrace)) {
				waits = true
				return nil
			}
		}
		if err := c.issue(ctx, tx, ca, &h, p); err != nil {
			return err
		}
		out = h.answer()
		return nil
	})
	if err == nil && waits {
		err = ErrSuspended
	}
	return out, err
}
