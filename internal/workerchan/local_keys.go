package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Keys that are made on the computer.
//
// Before the order the agent makes a key and answers with a certificate
// request. It keeps the key by the job, so the same job always gets the same
// request and an answer that was lost is asked for again. The certificate comes
// back with an import_pfx that says local_key: it carries no password and its
// artifact is only the certificate and its chain.

const (
	CreateRequest = "create_request"
	// Older servers accept "1" without checking the Windows service rules.
	// Keep that value exclusive to Linux, including on server rollback.
	LocalKeysHeader  = "Vernimp-Local-Keys"
	WindowsLocalKeys = "windows-1"
	WindowsKeyRules  = "windows-local-keys"
	maxKeyRequest    = 16 << 10
	localKeysPayload = "1.1.53"
)

// KeyRequest is the key and the request that an agent makes for an order.
type KeyRequest struct {
	Job string `json:"job"`
	pki.LocalRequest
}

// RequestResult is the answer to it. The request is public.
type RequestResult struct {
	CSR []byte `json:"csr"`
}

func (o Operation) keyRequestValid() bool {
	return o.Kind == CreateRequest && o.Request != nil && validID(o.Request.Job) && o.Request.Valid() && !o.LocalKey &&
		o.Root == nil && o.Enrollment == nil && o.AgentUpdate == nil && o.DNS == nil && o.Binding == nil &&
		len(o.Bindings) == 0 && o.Fingerprint == "" && o.Previous == nil && o.Current == ""
}

// needsLocalKeys says that an agent without them would refuse the operation.
func (o Operation) needsLocalKeys() bool { return o.Kind == CreateRequest || o.LocalKey }

// NoLocalKeys says why the computer cannot make the key of a certificate, or
// nothing if it can.
func (h Host) NoLocalKeys() string {
	switch {
	case h.WindowsRoleReport == rolesBlocked:
		return "A local administrator has stopped delivery on " + h.Label() + ". Allow delivery there first."
	case h.LocalKeys && (h.Linux != nil || h.payloadFrom(localKeysPayload)):
		return ""
	case h.AgentVersion == "":
		return "The agent on " + h.Label() + " has not checked in yet."
	case h.payloadFrom(localKeysPayload):
		return "Wait for the next check-in of the Windows agent on " + h.Label() + "."
	case h.Linux == nil:
		return "Update the Windows agent on " + h.Label() + " to a release with Windows scripts " + localKeysPayload + " or later. Wait for it to check in."
	}
	return "The agent on " + h.Label() + " is too old. Update it."
}

// LocalKeyRefusal describes a service that cannot use a key made on just
// this computer. The proxy uses CNG, but must share the farm's certificate.
func LocalKeyRefusal(kind string) string {
	switch kind {
	case LDAPSBinding:
		return "Keys made on the computer are not yet confirmed for LDAPS. Let VERNIMP make the key."
	case FederationBinding, FederationProxyBinding:
		return "AD FS and its proxies need the same certificate and private key. Let VERNIMP make the key."
	case SQLServerBinding:
		return "SQL Server needs a classic Windows key. Let VERNIMP make the key."
	case ExchangeBinding:
		return "Exchange needs a classic Windows key. Let VERNIMP make the key."
	}
	if NeedsClassicRSAKey(kind) {
		return "This service needs a classic Windows key. Let VERNIMP make the key."
	}
	return ""
}

// localKeyWait is the wait for an agent that cannot make keys, or can no longer.
func (h Host) localKeyWait() error {
	return &engine.Wait{After: time.Minute, Reason: h.NoLocalKeys(), Free: true}
}

// authorizeKey binds the operation to the order that runs, its certificate and
// the computer that was chosen for the key.
func (c *Channel) authorizeKey(ctx context.Context, tx *sql.Tx, j engine.Job, h identity, o Operation) error {
	if c.Approvals == nil || j.Kind != "issue" || j.SubjectType != "certificate" || o.Request == nil || o.Request.Job != j.ID || h.Mode != ModeDeliver {
		return ErrConflict
	}
	crt, err := store.CertificateForJob(ctx, tx, j.SubjectID, j.ID)
	if err != nil {
		return err
	}
	custody, err := store.CertificateKeyCustody(ctx, tx, crt.ID)
	if err != nil {
		return err
	}
	if crt.Archived || crt.Paused && j.Params["action"] == approval.ActionRenew || custody.ConnectionID == "" || custody.ConnectionID != h.ConnectionID || custody.JobID == j.ID {
		return ErrConflict
	}
	_, err = c.Approvals.Check(ctx, tx, j, approval.Scope{Certificate: crt.ID, CAProfile: crt.CAProfileID, DNSProfiles: crt.DNSProfileIDs})
	var parked *engine.Parked
	if errors.As(err, &parked) {
		return ErrConflict
	}
	return err
}

// keyRequestFailure is a refused or lost answer. The agent keeps the key, so
// asking again is safe.
func keyRequestFailure(state, result string, h Host) error {
	if state == "unknown" {
		return remote.Errorf(remote.Retryable, "%s did not say whether it made the key. It is asked again", h.Label())
	}
	var why FailureReason
	_ = json.Unmarshal([]byte(result), &why)
	if why = why.normalized(); why.Reason == "worker_read_only" {
		return h.requireDelivery()
	}
	if why.Reason == cause.LocalKeyMissing {
		return remote.Errorf(remote.Terminal, "The key for this order is no longer on %s. Choose Renew now to make a new key", h.Label())
	}
	err := remote.Errorf(remote.Retryable, "The agent on %s could not make the key", h.Label())
	if cause.IsHostRefusal(why.Reason) {
		return cause.With(err, cause.WorkerRefusedByHost, map[string]any{"hostReason": why.Reason})
	}
	return err
}
