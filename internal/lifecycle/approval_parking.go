package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const approvalRecheck = 15 * time.Minute

type approvalWork struct{ certificate, consumer, action string }

type approvalWait struct {
	revision string
	checked  time.Time
	scopes   []approval.Scope
	alert    approvalAlert // populated by a refused delivery
}

type approvalSchedule struct {
	clockBase        time.Time
	clockShift       time.Duration
	nextCleanup      time.Time
	nextManagedProbe time.Time
	probed           map[string]time.Time // when a binding that is still due was last taken up
	nextNetworkCheck time.Time
	mu               sync.Mutex // serializes scheduler passes, including their event cursor
	seq              int64
	waits            map[approvalWork]approvalWait
}

type approvalPass struct {
	now      time.Time
	previous map[approvalWork]approvalWait
	waits    map[approvalWork]approvalWait
	refused  map[DeliveryPair]string
}

func (p *approvalPass) waiting(work approvalWork, revision string) bool {
	previous, ok := p.previous[work]
	delay := spaced(approvalRecheck, work.certificate+":"+work.consumer+":"+work.action, 0)
	if !ok || previous.revision != revision || p.now.Before(previous.checked) || !p.now.Before(previous.checked.Add(delay)) {
		return false
	}
	p.waits[work] = previous
	return true
}

// refuse notes that only a person gets the version to the consumer.
func (p *approvalPass) refuse(consumerID string, v store.Version) {
	p.refused[DeliveryPair{ConsumerID: consumerID, CertificateID: v.CertificateID}] = v.ID
}

func (p *approvalPass) remember(work approvalWork, revision string, scopes []approval.Scope, alert approvalAlert) {
	p.waits[work] = approvalWait{revision, p.now, scopes, alert}
}

// Read committed audit events up to the head seen at the start of this pass.
// Events only wake work. A covering approval is always checked at admission.
// After a restart the first pass checks the durable jobs and alerts afresh.
func (s *Service) beginApprovalPass(ctx context.Context) (*approvalPass, error) {
	var head int64
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM audit_log`).Scan(&head); err != nil {
		return nil, err
	}
	state := &s.approvalSchedule
	if head < state.seq {
		state.waits = nil // a restored database has a different history
	}
	changes := approvalChanges{objects: map[approval.Ref]bool{}}
	for after := state.seq; len(state.waits) > 0 && after < head; {
		rows, err := s.Audit.Rows(ctx, after, 1000)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			if row.Seq > head {
				break
			}
			if err := s.approvalChange(ctx, &changes, row); err != nil {
				return nil, err
			}
		}
		after = rows[len(rows)-1].Seq
	}
	for work, wait := range state.waits {
		if slices.ContainsFunc(wait.scopes, changes.affects) {
			delete(state.waits, work)
		}
	}
	state.seq = head
	return &approvalPass{now: s.Clock.Now(), previous: state.waits, waits: map[approvalWork]approvalWait{}, refused: map[DeliveryPair]string{}}, nil
}

type approvalChanges struct {
	objects map[approval.Ref]bool
	pairs   []approvalWork
	singles []approval.Approval
}

func (s *Service) approvalChange(ctx context.Context, changes *approvalChanges, row audit.Row) error {
	switch row.Action {
	case "approval.created", "approval.revoked", "approval.expired", "approval.reconfirmed":
		grant, err := s.Approvals.Get(ctx, s.DB.SQL(), row.ObjectID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if grant.Kind == approval.Standing {
			changes.objects[approval.Ref{Type: "certificate", ID: grant.CertificateID}] = true
		} else {
			changes.singles = append(changes.singles, grant)
		}
	case "issuing_ca.policy_changed":
		changes.objects[approval.Ref{Type: "ca_profile", ID: row.ObjectID}] = true
	case "approval.superseded":
		changes.objects[approval.Ref{Type: "certificate", ID: row.ObjectID}] = true
	default:
		// Alert and job events can also be about these objects. Only changes
		// to the objects themselves wake an approval wait.
		if !strings.HasPrefix(row.Action, row.ObjectType+".") {
			return nil
		}
		switch row.ObjectType {
		case "certificate", "consumer", "binding", "ca_profile", "connection_profile", "dns_profile":
			changes.objects[approval.Ref{Type: row.ObjectType, ID: row.ObjectID}] = true
		}
		if row.ObjectType == "binding" {
			certificate, _ := row.Detail["certificate"].(string)
			consumer, _ := row.Detail["consumer"].(string)
			if certificate != "" && consumer != "" {
				changes.pairs = append(changes.pairs, approvalWork{certificate: certificate, consumer: consumer})
			}
		}
	}
	return nil
}

func (c approvalChanges) affects(scope approval.Scope) bool {
	changed := func(kind, id string) bool { return c.objects[approval.Ref{Type: kind, ID: id}] }
	if changed("certificate", scope.Certificate) || changed("consumer", scope.Consumer) ||
		changed("ca_profile", scope.CAProfile) || changed("connection_profile", scope.Connection) ||
		slices.ContainsFunc(scope.Bindings, func(id string) bool { return changed("binding", id) }) ||
		slices.ContainsFunc(scope.DNSProfiles, func(id string) bool { return changed("dns_profile", id) }) {
		return true
	}
	for _, pair := range c.pairs {
		if pair.certificate == scope.Certificate && (scope.Consumer == "" || pair.consumer == scope.Consumer) {
			return true
		}
	}
	for _, grant := range c.singles {
		if (grant.Action == scope.Action || grant.Action == approval.ActionFirstDelivery && scope.Action == approval.ActionDeliver) && slices.Contains(grant.Objects, approval.Ref{Type: "certificate", ID: scope.Certificate}) &&
			(scope.Consumer == "" || slices.Contains(grant.Objects, approval.Ref{Type: "consumer", ID: scope.Consumer})) {
			return true
		}
		if scope.Job != "" && grant.Action == approval.ActionRetry && slices.Contains(grant.Objects, approval.Ref{Type: "job", ID: scope.Job}) {
			return true
		}
	}
	return false
}

type approvalAlert struct {
	message  string
	stored   string
	evidence map[string]any
	refusal  *approval.RequiredError
}

// syncApprovalAlert leaves the row and its notifications alone when the
// episode and evidence are unchanged, including on the first pass after boot.
func (s *Service) syncApprovalAlert(ctx context.Context, kind, id, condition string, want approvalAlert) error {
	var message, stored string
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT message,renewal_evidence FROM alerts
		WHERE object_type=? AND object_id=? AND condition=? AND state='open'`, kind, id, condition).Scan(&message, &stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if want.message == "" {
		if err == nil {
			return s.Audit.CloseAlert(ctx, s.DB.SQL(), kind, id, condition)
		}
		return nil
	}
	if err == nil && message == want.message && stored == want.stored {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) && want.refusal != nil {
		if err := s.Approvals.Refused(ctx, "system", want.refusal); err != nil {
			return err
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.Audit.RaiseAlertEpisode(ctx, tx, kind, id, condition, want.message, want.evidence); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE alerts SET renewal_evidence=? WHERE object_type=? AND object_id=? AND condition=?`,
			want.stored, kind, id, condition)
		return err
	})
}

// A consumer can have more than one certificate waiting. Keep one alert open
// until all its waits clear. Pick a stable certificate for the details.
func (s *Service) deliveryApprovalAlerts(ctx context.Context, pass *approvalPass) error {
	wanted := map[string]approvalWork{}
	for work, wait := range pass.waits {
		if wait.alert.message != "" && (wanted[work.consumer].certificate == "" || work.certificate < wanted[work.consumer].certificate) {
			wanted[work.consumer] = work
		}
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT object_id FROM alerts
		WHERE object_type='consumer' AND condition=? AND state='open'`, ConditionApproval)
	if err != nil {
		return err
	}
	var closed []string
	for rows.Next() {
		var consumer string
		if err := rows.Scan(&consumer); err != nil {
			rows.Close()
			return err
		}
		if _, ok := wanted[consumer]; !ok {
			closed = append(closed, consumer)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, consumer := range closed {
		if err := s.Audit.CloseAlert(ctx, s.DB.SQL(), "consumer", consumer, ConditionApproval); err != nil {
			return err
		}
	}
	for consumer, work := range wanted {
		if err := s.syncApprovalAlert(ctx, "consumer", consumer, ConditionApproval, pass.waits[work].alert); err != nil {
			return err
		}
	}
	return nil
}
