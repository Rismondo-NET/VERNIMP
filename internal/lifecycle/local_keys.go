package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// keyConnectionParam names the computer that makes the key of an order. It is
// part of the job, so its steps are the same after a restart.
const keyConnectionParam = "key_connection"

// KeyWaitSQL is the connection of the computer that the order j waits for to
// make its key, or empty. A failed attempt is none of these waits.
const KeyWaitSQL = `CASE WHEN EXISTS(SELECT 1 FROM steps k WHERE k.job_id=j.id AND k.name='` + keyStep + `' AND k.outcome='` + engine.OutcomeWaiting + `')
	THEN COALESCE(json_extract(j.params,'$.` + keyConnectionParam + `'),'') ELSE '' END`

const keyStep = "key"

// keySteps are the steps in front of those of any issuer.
func (s *Service) keySteps(j engine.Job) []engine.Step {
	if j.Params[keyConnectionParam] == "" {
		return nil
	}
	// No reconciliation: the computer answers the same job with the same request.
	return []engine.Step{{Name: keyStep, Do: s.makeLocalKey}}
}

// makeLocalKey asks the computer for the request of this order. Nothing is
// ordered before a request with the right names, key and signature is here.
func (s *Service) makeLocalKey(ctx context.Context, job engine.Job) error {
	connection := job.Params[keyConnectionParam]
	cert, err := store.CertificateForJob(ctx, s.DB.SQL(), job.SubjectID, job.ID)
	if err != nil {
		return err
	}
	custody, err := store.CertificateKeyCustody(ctx, s.DB.SQL(), cert.ID)
	if err != nil {
		return err
	}
	if custody.ConnectionID != connection {
		return remote.Errorf(remote.Terminal, "the key of this certificate is made somewhere else now")
	}
	if custody.JobID == job.ID {
		// A crash can leave the public request committed and the step still
		// open. A replacement agent must also understand the eventual import.
		if why, err := noKeyOn(ctx, s.DB.SQL(), connection); err != nil {
			return err
		} else if why != "" {
			return &engine.Wait{After: time.Minute, Reason: why, Free: true}
		}
		return nil
	}
	if cert.Paused && job.Params["action"] == approval.ActionRenew {
		return &engine.Wait{After: time.Minute, Reason: "Renewal of this certificate is paused.", Free: true}
	}
	if s.Workers == nil {
		return remote.Errorf(remote.Terminal, "the worker listener is disabled")
	}
	want, err := pki.NewLocalRequest(cert.Identity, cert.Names, pki.KeyPolicy(cert.KeyPolicy))
	if err != nil {
		return remote.New(remote.Terminal, "build the certificate request", err)
	}
	raw, err := s.Workers.Call(ctx, connection, workerchan.Operation{Kind: workerchan.CreateRequest, Request: &workerchan.KeyRequest{Job: job.ID, LocalRequest: want}})
	if err != nil {
		return err
	}
	var answer workerchan.RequestResult
	if err := json.Unmarshal(raw, &answer); err != nil {
		return err
	}
	refused := func(why string) error {
		return remote.Errorf(remote.Terminal, "The computer sent a certificate request that does not fit. Nothing was ordered: %s", why)
	}
	public, err := want.Check(answer.CSR)
	if err != nil {
		return refused(err.Error())
	}
	key, err := pki.PublicKeyFingerprint(public)
	if err != nil {
		return refused(err.Error())
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := newLocalKey(ctx, tx, cert.ID, key); errors.Is(err, errKeyUsed) {
			return refused(err.Error())
		} else if err != nil {
			return err
		}
		if err := store.SetLocalKeyRequest(ctx, tx, cert.ID, connection, job.ID, answer.CSR); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "certificate.key_request_received", ObjectType: "certificate", ObjectID: cert.ID,
			Detail: map[string]any{"job": job.ID, "connection": connection, "public_key_sha256": key}})
	})
}

// errKeyReplaced is told to a person who retries an order from before.
var errKeyReplaced = conflictf("the computer has made a new key for a later order of this certificate. Choose Renew now instead of a retry")

// checkKeyNotReplaced refuses the retry of an order after a later one got a key
// from the computer. A certificate has one request, and it is for the later one.
func checkKeyNotReplaced(ctx context.Context, q store.Querier, j engine.Job) error {
	if j.Params[keyConnectionParam] == "" {
		return nil
	}
	custody, err := store.CertificateKeyCustody(ctx, q, j.SubjectID)
	if err != nil {
		return err
	}
	var later bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs owner JOIN jobs retried ON owner.rowid>retried.rowid WHERE owner.id=? AND retried.id=?)`,
		custody.JobID, j.ID).Scan(&later); err != nil {
		return err
	}
	if later {
		return errKeyReplaced
	}
	return nil
}

var errKeyUsed = errors.New("the key was used before")

// newLocalKey refuses a key that any version of the certificate has already, or
// that somebody reported as leaked.
func newLocalKey(ctx context.Context, q store.Querier, certificateID, key string) error {
	if leaked, err := store.KeyLeaked(ctx, q, key); err != nil {
		return err
	} else if leaked {
		return errKeyUsed
	}
	versions, err := store.ListVersions(ctx, q, certificateID)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if used, err := store.LeafKey(v.LeafPEM); err != nil {
			return err
		} else if used == key {
			return errKeyUsed
		}
	}
	return nil
}

// checkKeyReaches refuses a system that the private key cannot get to. It is
// known from the start, also before the first order.
func checkKeyReaches(ctx context.Context, q store.Querier, certificateID, connectionID, kind string) error {
	custody, err := store.CertificateKeyCustody(ctx, q, certificateID)
	if err != nil {
		return err
	}
	if custody.DeliversTo(connectionID) {
		if why := workerchan.LocalKeyRefusal(kind); custody.ConnectionID != "" && why != "" {
			return conflictf("%s", why)
		}
		return nil
	}
	if custody.Elsewhere {
		return invalid("this certificate uses a private key held outside VERNIMP")
	}
	if known, err := knowsComputer(ctx, q, custody.ConnectionID); err != nil {
		return err
	} else if !known {
		return errKeyStays
	}
	computer, err := store.GetConnectionProfile(ctx, q, custody.ConnectionID)
	if err != nil {
		return err
	}
	return conflictf("the private key of this certificate is on %s and cannot leave it. Add a certificate for this system", computer.Name)
}

// errKeyStays is all a team hears of a computer that it may not use.
var errKeyStays = conflictf("the private key of this certificate cannot leave the computer that made it. Add a certificate for this system")

// knowsComputer reports whether whoever asks may see the name of a computer. A
// person limited to teams, or the team a setup belongs to, needs its grant.
func knowsComputer(ctx context.Context, q store.Querier, connectionID string) (bool, error) {
	teams, limited := authz.ReadableTeams(ctx)
	limited = limited && !authz.VisibleOwner(ctx, "")
	if authorize, ok := ctx.Value(teamAuthorizationKey{}).(teamAuthorization); ok {
		team, err := authorize(ctx, q)
		if err != nil {
			return false, err
		}
		teams, limited = []string{team}, true
	}
	if !limited {
		return true, nil
	}
	granted, err := store.ConnectionTeamIDs(ctx, q, connectionID)
	return slices.ContainsFunc(granted, func(id string) bool { return slices.Contains(teams, id) }), err
}

// checkVersionKey is checkKeyReaches for one version, whose key can be gone.
func checkVersionKey(ctx context.Context, q store.Querier, v store.Version, connectionID string) error {
	if err := checkKeyReaches(ctx, q, v.CertificateID, connectionID, ""); err != nil || v.KeySecretID != "" {
		return err
	}
	custody, err := store.CertificateKeyCustody(ctx, q, v.CertificateID)
	if err == nil && custody.Here() {
		err = invalid("this certificate version uses a private key held outside VERNIMP")
	}
	return err
}

// noKeyOn says why the system behind a connection cannot make the key of a
// certificate, or nothing if it can.
func noKeyOn(ctx context.Context, q store.Querier, connectionID string) (string, error) {
	h, err := agentOf(ctx, q, connectionID)
	if err != nil {
		return "", err
	}
	if h.ID == "" {
		return "This system is not run by an agent. VERNIMP has to send it the key.", nil
	}
	return h.NoLocalKeys(), nil
}

func (s *Service) checkKeyConnection(ctx context.Context, q store.Querier, actingTeam string, in CertificateInput) error {
	if in.KeyConnectionID == "" {
		return nil
	}
	if in.RequestID != "" || len(in.externalCSR) != 0 || in.changes {
		return invalid("only a new certificate without a request can have its key made on a computer")
	}
	if actingTeam != "" {
		if err := authz.CheckTeamConnection(ctx, q, actingTeam, in.KeyConnectionID); err != nil {
			return err
		}
	}
	if _, err := store.GetConnectionProfile(ctx, q, in.KeyConnectionID); errors.Is(err, store.ErrNotFound) {
		return invalid("unknown connection profile")
	} else if err != nil {
		return err
	}
	why, err := noKeyOn(ctx, q, in.KeyConnectionID)
	if err == nil && why != "" {
		err = conflictf("the private key cannot be made there. %s", why)
	}
	return err
}
