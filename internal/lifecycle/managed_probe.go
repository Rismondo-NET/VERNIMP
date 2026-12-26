package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	managedHealthy = 6 * time.Hour
	managedRetry   = 30 * time.Minute
	// After a delivery that did not succeed. With its jitter the longest wait
	// stays below managedHealthy, after which a check counts as out of date.
	managedFirst   = 5 * time.Minute
	managedLongest = 4 * time.Hour
	managedBatch   = 4
	liveExpiring   = "live_expiring:"
)

type managedCheck struct {
	consumer, binding, connection, deployment string
	endpoint                                  store.Endpoint // the one that is due first
	due                                       time.Time
}

// unprovedDue is when an endpoint is checked after a delivery that did not
// succeed: a few minutes after the delivery last changed, then after about as
// long as it has been left alone. A place that somebody repairs turns right
// soon, and one that stays wrong is not asked all day. What was seen before the
// delivery changed says nothing about now.
func unprovedDue(binding string, changed, checked time.Time) time.Time {
	from := later(changed, checked)
	return from.Add(spaced(min(max(from.Sub(changed), managedFirst), managedLongest), binding, 0))
}

// Every binding with an address is checked, however its last delivery ended. The
// check belongs to the newest plan of the binding. A first delivery that stopped
// before it had one keeps the checks itself. Without any delivery nothing says
// which version is expected, and there is no record to keep a check with.
// Each current (host, port, SNI) has its own durable observation clock. The
// earliest one decides when to check the set.
func (s *Service) dueManagedChecks(ctx context.Context) ([]managedCheck, error) {
	all, err := s.managedChecks(ctx, "")
	now := s.Clock.Now()
	return slices.DeleteFunc(all, func(c managedCheck) bool { return c.due.After(now) }), err
}

// NextLiveChecks says when the bindings of a certificate are checked again by
// themselves. One that is missing is not, for example while it is paused or
// because this server may not contact its address.
func (s *Service) NextLiveChecks(ctx context.Context, certificateID string) (map[string]time.Time, error) {
	next := map[string]time.Time{}
	if s.Deployer == nil || s.Engine == nil || s.checkRestore(ctx) != nil {
		return next, nil
	}
	all, err := s.managedChecks(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	for _, check := range all {
		ok, err := s.reachable(ctx, check)
		if err != nil {
			return nil, err
		}
		if ok {
			next[check.binding] = later(check.due, s.Clock.Now())
		}
	}
	return next, nil
}

// managedChecks lists them for one certificate, or for all.
func (s *Service) managedChecks(ctx context.Context, certificateID string) ([]managedCheck, error) {
	_, fromTarget := s.endpointKinds()
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT b.consumer_id,b.id,c.connection_profile_id,COALESCE(p.deployment_id,d.id),
		json_extract(ep.value,'$.host'),json_extract(ep.value,'$.port'),json_extract(ep.value,'$.sni'),
		d.state=?,d.updated_ms,o.checked_ms,COALESCE(o.fingerprint_match=1 AND o.error='' AND o.chain_result=? AND o.name_match=1,0),
		COALESCE((p.deployment_id,p.state,p.superseded_by)=(d.id,?,''),0)
			AND MIN(COALESCE(o.fingerprint_match=1 AND o.error='',0)) OVER (PARTITION BY b.id)
		FROM bindings b JOIN consumers c ON c.id=b.consumer_id
		JOIN certificates cert ON cert.id=b.certificate_id
		JOIN deployments d ON d.id=(`+store.LatestBindingAttemptSQL+`)
		LEFT JOIN deployment_bindings p ON p.rowid=(`+store.LatestBindingPlanSQL+`)
		JOIN json_each(CASE WHEN json_array(c.adapter,b.kind) IN (SELECT value FROM json_each(?)) THEN p.endpoints ELSE b.endpoints END) ep ON ep.type='object'
		LEFT JOIN observations o ON o.rowid=(SELECT x.rowid FROM observations x
			WHERE x.deployment_id=COALESCE(p.deployment_id,d.id) AND x.binding_id=b.id
			AND x.host=json_extract(ep.value,'$.host') AND x.port=json_extract(ep.value,'$.port')
			AND x.sni=json_extract(ep.value,'$.sni') ORDER BY x.checked_ms DESC,x.rowid DESC LIMIT 1)
		WHERE c.paused=0 AND cert.paused=0 AND (?='' OR cert.id=?) AND json_array(c.adapter,b.kind) NOT IN (SELECT value FROM json_each(?))
		ORDER BY b.id,ep.key`,
		deploy.StateSucceeded, tlsprobe.ChainOK, store.BindBound, deploy.ModeImport, deploy.ModeImport, store.JSONString(fromTarget), certificateID, certificateID, s.Adapters.ReadBackOnlyKinds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []managedCheck
	for rows.Next() {
		var check managedCheck
		var succeeded, healthy, editedBack bool
		var changed int64
		var checked sql.NullInt64
		if err := rows.Scan(&check.consumer, &check.binding, &check.connection, &check.deployment,
			&check.endpoint.Host, &check.endpoint.Port, &check.endpoint.SNI, &succeeded, &changed, &checked, &healthy, &editedBack); err != nil {
			return nil, err
		}
		switch last := store.FromNullMs(checked); {
		case !succeeded:
			check.due = unprovedDue(check.binding, store.T(changed), last)
		case !checked.Valid, editedBack:
			// A good result at every address of a place that is not verified is
			// from before the address was edited back.
			check.due = store.T(changed)
		case healthy:
			check.due = last.Add(managedHealthy)
		default:
			check.due = last.Add(managedRetry)
		}
		if n := len(all); n == 0 || all[n-1].binding != check.binding {
			all = append(all, check)
		} else if check.due.Before(all[n-1].due) {
			all[n-1] = check
		}
	}
	return all, rows.Err()
}

// reachable reports whether this server may contact anything for the check. An
// empty list of device networks, also one held after a restore, allows nothing
// but this server's own console and public addresses of a cloud service. Then
// nobody is asked, and what is served stays unknown.
func (s *Service) reachable(ctx context.Context, check managedCheck) (bool, error) {
	conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), check.connection)
	if err != nil {
		return false, err
	}
	b, err := store.GetBinding(ctx, s.DB.SQL(), check.binding)
	if err != nil {
		return false, err
	}
	adapter, err := s.Adapters.Get(conn.Adapter)
	if err != nil {
		return false, nil
	}
	if kind, ok := adapter.Manifest().BindingKind(b.Kind); !ok || kind.PublicEndpoint {
		return ok, nil
	}
	policy, err := s.Deployer.BindingProbePolicy(conn, adapter, adapters.Binding{Kind: b.Kind, Params: b.Params}, check.endpoint)
	return err == nil && policy.ExactIP.IsValid() || !s.Deployer.Environments.Devices(conn.Environment).Empty(), nil
}

// reserveProbe takes the same device lock as a delivery. Without an error or a
// release function the check has to wait, or there is nobody it may ask.
//
// Work on the device goes first. A job that has been waiting for hours, such as
// for an agent that does not answer, must not hide what is served meanwhile. The
// lock keeps the server's part of it from starting during the check, but an agent
// may come back in those seconds and take the job: such a reading proves nothing,
// and the delivery is checked again when it has ended.
func (s *Service) reserveProbe(ctx context.Context, check managedCheck, now time.Time) (func(), error) {
	if ok, err := s.reachable(ctx, check); err != nil || !ok {
		return nil, err
	}
	key, err := deploy.LockKeyOf(ctx, s.DB.SQL(), check.connection)
	if err != nil {
		return nil, err
	}
	release, ok := s.Engine.TryReadLock(key)
	if !ok {
		return nil, nil
	}
	var busy bool
	err = s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs j
		WHERE j.lock_key=? AND j.state IN ('queued','running') AND (j.created_ms>? OR EXISTS(SELECT 1 FROM worker_operations o
			WHERE o.job_id=j.id AND o.lease<>'' AND o.state<>'reported' AND o.expires_ms>?)))`,
		key, store.Ms(now.Add(-managedHealthy)), store.Ms(now)).Scan(&busy)
	if err != nil || busy {
		release()
		return nil, err
	}
	return release, nil
}

// Schedule holds the scheduler mutex and has checked the update and restore
// holds. Reserve the same device lock as delivery before re-reading the plan.
// Bound the pass to one parallel batch, even when a whole site is offline or
// everything is due after a restart.
func (s *Service) scheduleManagedProbes(ctx context.Context) error {
	now := s.Clock.Now()
	if s.Deployer == nil || s.Engine == nil || now.Before(s.approvalSchedule.nextManagedProbe) {
		return nil
	}
	s.approvalSchedule.nextManagedProbe = now.Add(time.Minute)
	due, err := s.dueManagedChecks(ctx)
	if err != nil {
		return err
	}
	// A check that failed before it recorded anything is still due. It waits
	// behind the others, or a few of them would take every pass.
	tried := map[string]time.Time{}
	for i, check := range due {
		if at, ok := s.approvalSchedule.probed[check.binding]; ok {
			tried[check.binding], due[i].due = at, later(check.due, at)
		}
	}
	s.approvalSchedule.probed = tried
	slices.SortStableFunc(due, func(a, b managedCheck) int { return a.due.Compare(b.due) })
	var wg sync.WaitGroup
	var errs [managedBatch]error
	started := 0
	for _, check := range due {
		if started == managedBatch || ctx.Err() != nil {
			break
		}
		release, err := s.reserveProbe(ctx, check, now)
		if err == nil && release == nil {
			continue
		}
		index := started
		started++
		tried[check.binding] = now
		if err != nil {
			errs[index] = fmt.Errorf("live check of binding %s: %w", check.binding, err)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer release()
			defer processwork.Contain(ctx, &errs[index])
			if err := s.checkRestore(ctx); err != nil {
				errs[index] = err
				return
			}
			_, errs[index] = s.probeBinding(ctx, "system", check.consumer, check.binding, check.deployment)
		}()
	}
	wg.Wait()
	return errors.Join(errs[:]...)
}

func expiryEndpoint(host string, port int, sni string) string {
	endpoint := net.JoinHostPort(host, strconv.Itoa(port))
	if sni != "" && sni != host {
		endpoint += " (SNI " + sni + ")"
	}
	return endpoint
}

func servedExpiryMessage(endpoint string, end time.Time, ended bool) string {
	verb := "expires"
	if ended {
		verb = "ended"
	}
	return fmt.Sprintf("The certificate last observed on %s %s at %s. Check the served version and its renewal.", endpoint, verb, end.UTC().Format(time.RFC3339))
}

// Each fresh probe supplies the expiry of the leaf presented on the wire,
// even when that leaf is untrusted or not in the inventory.
func (s *Service) checkServedExpiry(ctx context.Context, result deploy.BindingProbe) error {
	policy, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	lives, err := store.VersionLifetimes(ctx, s.DB.SQL(), result.Deployment.CertificateID)
	if err != nil {
		return err
	}
	var manual bool
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificates c JOIN ca_profiles ca ON ca.id=c.ca_profile_id
		WHERE c.id=? AND ca.source=?)`, result.Deployment.CertificateID, store.CASourceManual).Scan(&manual); err != nil {
		return err
	}
	complete := len(result.Observations) > 0
	var soonest time.Time
	var endpoint string
	for _, o := range result.Observations {
		if o.Error != "" || o.ServedLeafFP == "" || o.ServedNotAfter.IsZero() {
			complete = false
			continue
		}
		if !o.ServedNotAfter.Before(s.Clock.Now().Add(policy.ExpiryNotice(lives[o.ServedLeafFP], !manual))) {
			continue
		}
		if soonest.IsZero() || o.ServedNotAfter.Before(soonest) {
			soonest = o.ServedNotAfter
			endpoint = expiryEndpoint(o.Host, o.Port, o.SNI)
		}
	}
	consumer, condition := result.Deployment.ConsumerID, liveExpiring+result.Place.BindingID
	if !soonest.IsZero() {
		ended := !soonest.After(s.Clock.Now())
		message := servedExpiryMessage(endpoint, soonest, ended)
		return s.DB.Tx(ctx, func(tx *sql.Tx) error {
			// A check may finish as the operator unpairs the service.
			b, err := store.GetBinding(ctx, tx, result.Place.BindingID)
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if b.ConsumerID != consumer || b.CertificateID != result.Deployment.CertificateID {
				return nil
			}
			if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, "consumer", consumer, condition, message, expiryEvidence(ended)); err != nil {
				return err
			}
			return store.SetAlertEvidence(ctx, tx, "consumer", consumer, condition, expiryEvidence(ended))
		})
	}
	if complete {
		return s.Audit.CloseAlert(ctx, s.DB.SQL(), "consumer", consumer, condition)
	}
	return nil
}

// ReconcileBindingAlerts repairs stale open alerts left by earlier versions.
// Only affected consumer/certificate pairs are considered. No target is probed.
func (s *Service) ReconcileBindingAlerts(ctx context.Context) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		alerts, err := store.ListAlertsByState(ctx, tx, "open")
		if err != nil {
			return err
		}
		seen := map[[2]string]bool{}
		for _, a := range alerts {
			if a.ObjectType != "consumer" {
				continue
			}
			prefix, id, ok := strings.Cut(a.Condition, ":")
			if !ok || id == "" {
				continue
			}
			switch prefix + ":" {
			case liveExpiring:
				b, err := store.GetBinding(ctx, tx, id)
				if errors.Is(err, store.ErrNotFound) {
					err = s.Audit.CloseAlertWithReason(ctx, tx, "consumer", a.ObjectID, a.Condition, "binding removed")
				} else if err == nil && b.ConsumerID == a.ObjectID {
					var adapter string
					err = tx.QueryRowContext(ctx, "SELECT adapter FROM consumers WHERE id=?", a.ObjectID).Scan(&adapter)
					if err == nil && s.Adapters.ReadBackOnly(adapter, b.Kind, b.Params) {
						err = s.Audit.CloseAlertWithReason(ctx, tx, "consumer", a.ObjectID, a.Condition, "binding supports read-back only")
					}
				}
				if err != nil {
					return err
				}
			case deploy.ConditionNotServing, deploy.ConditionChain, deploy.ConditionName:
				key := [2]string{a.ObjectID, id}
				if seen[key] {
					continue
				}
				seen[key] = true
				if err := s.Deployer.BindingRemoved(ctx, tx, a.ObjectID, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
