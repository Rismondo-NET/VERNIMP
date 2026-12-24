package acme

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// What the CA says about an order that a person wants to close.
const (
	OutcomeNone       = "none"       // the CA was never asked to issue
	OutcomeRefused    = "refused"    // the CA ended the order without a certificate
	OutcomeProcessing = "processing" // the CA still works on it
	OutcomeIssued     = "issued"     // the CA issued a certificate that was not collected
	OutcomeUnknown    = "unknown"    // the CA gave no answer that settles it
	OutcomeCollected  = "collected"  // the certificate is in the inventory
	OutcomeEnded      = "ended"      // the order ended earlier, and its job says how
)

// ReadOutcome asks the CA what became of the job's order when it may have
// issued a certificate that was not collected. It only reads. The error says
// why the outcome stays unknown and is nil otherwise; failed tells that the
// question itself could not be answered from the local records.
func (s *Issuer) ReadOutcome(ctx context.Context, job engine.Job) (outcome string, why, failed error) {
	pending, err := s.UncollectedIn(ctx, s.DB.SQL(), job.ID)
	if err != nil {
		return "", nil, err
	}
	if !pending {
		return OutcomeNone, nil, nil
	}
	var url string
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT o.order_url FROM acme_orders o WHERE o.job_id=? AND `+uncollectedOrder+` ORDER BY o.rowid DESC LIMIT 1`, job.ID).Scan(&url); err != nil {
		return "", nil, err
	}
	sub, err := s.load(ctx, job.Params[ParamCertificate], job.ID) // a retired CA can still be asked
	if err != nil {
		return "", nil, err
	}
	if err := s.Environments.CheckStaging(sub.ca.Environment, sub.ca.DirectoryURL); err != nil {
		return OutcomeUnknown, err, nil
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return OutcomeUnknown, err, nil
	}
	so, err := cl.order(url)
	if err != nil {
		return OutcomeUnknown, err, nil
	}
	switch so.Status {
	case legoacme.StatusInvalid:
		return OutcomeRefused, nil, nil
	case legoacme.StatusPending, legoacme.StatusReady:
		return OutcomeNone, nil, nil // the request to issue never arrived
	case legoacme.StatusProcessing:
		return OutcomeProcessing, nil, nil
	case legoacme.StatusValid:
		return OutcomeIssued, nil, nil
	}
	return OutcomeUnknown, errors.New("the CA reported a status VERNIMP does not know"), nil
}

// CloseIn ends the open orders of a job that a person closes. The outcome was
// read back at the CA before; it stays on record with the order.
func (s *Issuer) CloseIn(ctx context.Context, tx *sql.Tx, job engine.Job, actor, outcome string) error {
	rows, err := tx.QueryContext(ctx, `SELECT o.id,o.state,o.ca_profile_id FROM acme_orders o WHERE o.job_id=? AND (o.state IN ('creating','open','finalizing') OR (`+uncollectedOrder+`))`, job.ID)
	if err != nil {
		return err
	}
	type order struct{ id, state, ca string }
	var open []order
	for rows.Next() {
		var o order
		if err := rows.Scan(&o.id, &o.state, &o.ca); err != nil {
			rows.Close()
			return err
		}
		open = append(open, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range open {
		if err := s.setOrderState(ctx, tx, o.id, orderAbandoned); err != nil {
			return err
		}
		if o.state == orderCreating { // its creation was never answered
			if err := store.CountAbandonedOrder(ctx, tx, o.ca); err != nil {
				return err
			}
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "acme.order.closed", ObjectType: "certificate", ObjectID: job.SubjectID,
			Detail: map[string]any{"order": o.id, "job": job.ID, "outcome": outcome}}); err != nil {
			return err
		}
	}
	return nil
}

// LeftRecord is a DNS record that an order left at its provider.
type LeftRecord struct {
	Name      string `json:"name"`
	ProfileID string `json:"dnsProfileId"`
	Provider  string `json:"provider"`
}

// LeftRecords lists the DNS records of the job's orders that are still in
// place. Answers of this server's own listeners are not among them.
func (s *Issuer) LeftRecords(ctx context.Context, q store.Querier, jobID string) ([]LeftRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT r.name,p.id,p.name,p.provider FROM dns_records r JOIN acme_orders o ON o.id=r.order_id
		JOIN dns_profiles p ON p.id=r.dns_profile_id WHERE o.job_id=? AND r.state<>'removed' ORDER BY r.name,p.name`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LeftRecord{}
	for rows.Next() {
		var r LeftRecord
		var kind string
		if err := rows.Scan(&r.Name, &r.ProfileID, &r.Provider, &kind); err != nil {
			return nil, err
		}
		if def, err := s.DNS.Lookup(kind); err == nil && def.Challenge != "" {
			continue
		}
		r.Name = strings.TrimSuffix(r.Name, ".")
		out = append(out, r)
	}
	return out, rows.Err()
}

// LeftOpen names the jobs among ids whose order is not settled at the CA, or
// left a DNS record.
func LeftOpen(ctx context.Context, q store.Querier, ids []string) ([]string, error) {
	data, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT j.id FROM jobs j WHERE j.id IN (SELECT value FROM json_each(?)) AND (
		EXISTS (SELECT 1 FROM acme_orders o WHERE o.job_id=j.id AND (j.state='failed' AND (o.state IN ('creating','open','finalizing') OR (`+uncollectedOrder+`))
			OR EXISTS (SELECT 1 FROM dns_records r WHERE r.order_id=o.id AND r.state<>'removed')))
		OR j.state='failed' AND EXISTS (SELECT 1 FROM adcs_requests a WHERE a.job_id=j.id AND a.state IN ('submitting','unknown','pending','parked')))`, string(data))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
