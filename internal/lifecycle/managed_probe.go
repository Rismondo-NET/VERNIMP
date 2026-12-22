package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	managedHealthy = 6 * time.Hour
	managedRetry   = 30 * time.Minute
	managedBatch   = 4
	liveExpiring   = "live_expiring:"
)

type managedCheck struct {
	consumer, binding, connection, deployment string
}

// Use the binding's latest non-import delivery, even when it is still running or has
// rolled back. Never fall back to probing a previous version in those cases.
// Each current (host, port, SNI) has its own durable observation clock. A new
// endpoint is due immediately. The earliest one decides when to check the set.
func (s *Service) dueManagedChecks(ctx context.Context) ([]managedCheck, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT b.consumer_id,b.id,c.connection_profile_id,d.id,
		MIN(COALESCE(o.checked_ms + CASE WHEN o.fingerprint_match=1 AND o.error=''
			AND o.chain_result=? AND o.name_match=1 THEN ? ELSE ? END,0)) AS due
		FROM bindings b JOIN consumers c ON c.id=b.consumer_id
		JOIN certificates cert ON cert.id=b.certificate_id
		JOIN deployments d ON d.id=(`+store.LatestBindingAttemptSQL+`)
		JOIN deployment_bindings p ON p.deployment_id=d.id AND p.binding_id=b.id
		JOIN json_each(p.endpoints) ep ON ep.type='object'
		LEFT JOIN observations o ON o.rowid=(SELECT x.rowid FROM observations x
			WHERE x.deployment_id=d.id AND x.binding_id=b.id AND x.purpose='deploy'
			AND x.host=json_extract(ep.value,'$.host') AND x.port=json_extract(ep.value,'$.port')
			AND x.sni=json_extract(ep.value,'$.sni') ORDER BY x.checked_ms DESC,x.rowid DESC LIMIT 1)
		WHERE c.paused=0 AND cert.paused=0 AND d.state=? AND d.stage IN ('bound','verified')
			AND p.state IN (?,?) AND p.superseded_by=''
   AND json_array(c.adapter,b.kind) NOT IN (SELECT value FROM json_each(?))
		GROUP BY b.id HAVING due<=? ORDER BY due,b.id`,
		tlsprobe.ChainOK, managedHealthy.Milliseconds(), managedRetry.Milliseconds(), deploy.ModeImport,
		deploy.StateSucceeded, store.BindBound, store.BindVerified, s.Adapters.ReadBackOnlyKinds(), store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var due []managedCheck
	for rows.Next() {
		var check managedCheck
		var at int64
		if err := rows.Scan(&check.consumer, &check.binding, &check.connection, &check.deployment, &at); err != nil {
			return nil, err
		}
		due = append(due, check)
	}
	return due, rows.Err()
}

// Schedule holds the scheduler mutex and has checked the update and restore
// holds. Reserve the same device lock as delivery before re-reading the plan.
// Bound the pass to one parallel batch, even when a whole site is offline.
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
	var wg sync.WaitGroup
	var errs [managedBatch]error
	started := 0
	for _, check := range due {
		if started == managedBatch || ctx.Err() != nil {
			break
		}
		key, err := deploy.LockKeyOf(ctx, s.DB.SQL(), check.connection)
		if err != nil {
			errs[started] = err
			break
		}
		release, ok := s.Engine.TryReadLock(key)
		if !ok {
			continue
		}
		var busy bool
		err = s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs
			WHERE lock_key=? AND state IN ('queued','running'))`, key).Scan(&busy)
		if err != nil || busy {
			release()
			if err != nil {
				errs[started] = err
				break
			}
			continue
		}
		index := started
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer release()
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

func servedExpiryMessage(endpoint string, end time.Time) string {
	return fmt.Sprintf("The certificate last observed on %s expires at %s. Check the served version and its renewal.", endpoint, end.UTC().Format(time.RFC3339))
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
		message := servedExpiryMessage(endpoint, soonest)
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
			return s.Audit.RaiseAlert(ctx, tx, "consumer", consumer, condition, message)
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
					if err == nil && s.Adapters.ReadBackOnly(adapter, b.Kind) {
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
