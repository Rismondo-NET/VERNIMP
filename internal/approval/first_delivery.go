package approval

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ActionFirstDelivery approves exactly the first delivery of a certificate to
// the places it names. Who chooses "deliver" for a new place gives it with that
// choice. It has no end date, because an order can take days: it ends when it is
// used or revoked, when the person who gave it may not approve any more, when
// the certificate is not the one that was approved, or when a place it names
// does not wait for its first delivery any more, see EndFirstDelivery.
const ActionFirstDelivery = "first_delivery"

// firstDeliveryType names what is delivered: the certificate as it was when the
// approval was given. An approval to pair that names it also approves the first
// delivery to the new place.
const firstDeliveryType = "first_delivery"

// StateNotGiver is why a first delivery approval does not count, see FirstDeliveryState.
const StateNotGiver = "approver_disabled"

// FirstDeliveryOf is what Scope.FirstDelivery has to be for the certificate.
func FirstDeliveryOf(c store.Certificate) string { return reissueCertificate(c) }

// grantFirstDelivery records the approval that an approval to pair names, once
// the place exists. It is given by the same person with the same confirmation.
func (s *Service) grantFirstDelivery(ctx context.Context, tx *sql.Tx, from Approval, sc Scope, bindingID string) error {
	a := Approval{ID: store.NewID("apv"), Kind: SingleUse, State: StateActive, Action: ActionFirstDelivery, CertificateID: sc.Certificate, BindingIDs: []string{bindingID},
		Reason: from.Reason, CreatedBy: from.CreatedBy, Created: s.Clock.Now(), Auto: from.Auto, Via: from.Via}
	a.Objects = Scope{Action: ActionFirstDelivery, Certificate: sc.Certificate, Consumer: sc.Consumer, Bindings: a.BindingIDs, FirstDelivery: sc.FirstDelivery}.Named()
	given, err := confirmationOf(ctx, tx, from)
	if err != nil {
		return err
	}
	return s.insertConfirmed(ctx, tx, a, noCAPolicy, given)
}

// PairFirstDelivery turns the first delivery that the approval of a pairing
// names into an approval of its own. The pairing was admitted with sc.
func (s *Service) PairFirstDelivery(ctx context.Context, tx *sql.Tx, approvalID string, sc Scope, bindingID string) error {
	if sc.FirstDelivery == "" || approvalID == "" {
		return nil
	}
	from, err := s.Get(ctx, tx, approvalID)
	if err != nil {
		return err
	}
	return s.grantFirstDelivery(ctx, tx, from, sc, bindingID)
}

// EndFirstDelivery ends every approval for the first delivery to a place, in the
// transaction in which the place stops waiting for it. It must never pay for a
// later delivery. job is the first delivery, whichever approval paid for it, and
// uses them all up. It is empty when the place was removed: an approval that
// names another place then stays.
func (s *Service) EndFirstDelivery(ctx context.Context, tx *sql.Tx, actor, bindingID, job string) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE action=? AND state='active' AND EXISTS(SELECT 1 FROM json_each(binding_ids) WHERE value=?)
		AND (?<>'' OR NOT EXISTS(SELECT 1 FROM bindings WHERE id IN (SELECT value FROM json_each(binding_ids))))`, ActionFirstDelivery, bindingID, job)
	if err != nil {
		return err
	}
	due, err := collect(rows)
	if err != nil {
		return err
	}
	for _, a := range due {
		if job == "" {
			err = s.revoke(ctx, tx, actor, a.ID, false)
		} else {
			_, err = s.spend(ctx, tx, a, Need{Named: a.Objects}, Scope{Action: ActionDeliver}, actor, job, nil)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (a Approval) firstDeliveryOf() string {
	for _, o := range a.Objects {
		if o.Type == firstDeliveryType {
			return o.ID
		}
	}
	return ""
}

// draftFirstDelivery checks an approval for places that exist already and wait
// for their first delivery.
func draftFirstDelivery(ctx context.Context, q store.Querier, a *Approval) error {
	var consumer string
	for _, o := range a.Objects {
		switch o.Type {
		case "certificate":
			a.CertificateID = o.ID
		case "consumer":
			consumer = o.ID
		case "binding":
			a.BindingIDs = append(a.BindingIDs, o.ID)
		}
	}
	c, err := store.GetCertificate(ctx, q, a.CertificateID)
	if err != nil {
		return invalid("name the certificate that is delivered")
	}
	want := Scope{Action: a.Action, Certificate: c.ID, Consumer: consumer, Bindings: a.BindingIDs, FirstDelivery: FirstDeliveryOf(c)}.Named()
	if len(a.BindingIDs) == 0 || consumer == "" || !slices.Equal(sortedRefs(a.Objects), sortedRefs(want)) {
		return invalid("the certificate or its places changed. Review the first delivery again")
	}
	for _, id := range a.BindingIDs {
		if b, err := store.GetBinding(ctx, q, id); err != nil || b.CertificateID != c.ID || b.ConsumerID != consumer {
			return invalid("binding %s belongs to another certificate or system", id)
		} else if b.FirstDelivery != store.FirstDeliveryAutomatic {
			return invalid("binding %s does not wait for its first delivery", id)
		}
	}
	return nil
}

// FirstDeliveryState says why an approval that was given for the first delivery
// to a place does not count now: its state, or empty if none was given.
func (s *Service) FirstDeliveryState(ctx context.Context, q store.Querier, b store.Binding) (string, error) {
	a, err := scan(q.QueryRowContext(ctx, `SELECT `+cols+` FROM approvals WHERE action=? AND EXISTS(SELECT 1 FROM json_each(binding_ids) WHERE value=?)
		ORDER BY created_ms DESC,rowid DESC LIMIT 1`, ActionFirstDelivery, b.ID))
	if err != nil {
		return "", notFoundIsNone(err)
	}
	c, err := store.GetCertificate(ctx, q, b.CertificateID)
	if err != nil {
		return "", err
	}
	if a.State == StateActive && a.firstDeliveryOf() != FirstDeliveryOf(c) {
		return StateScopeChanged, nil
	}
	if disabled, err := a.approverDisabled(ctx, q); err != nil || disabled && a.State == StateActive {
		return StateNotGiver, err
	}
	return a.Status(s.Clock.Now()), nil
}

func notFoundIsNone(err error) error {
	if err == store.ErrNotFound {
		return nil
	}
	return err
}

// firstDeliveries are the live first delivery approvals for the scope of a
// delivery. They cover it only together: each place that the delivery changes
// has its own, or a standing approval covers it.
func (s *Service) firstDeliveries(ctx context.Context, q store.Querier, live []Approval, sc Scope) ([]Approval, error) {
	left := sc.firstDeliveryPlaces()
	if len(left) == 0 {
		return nil, nil
	}
	var out []Approval
	c, err := store.GetCertificate(ctx, q, sc.Certificate)
	if err != nil {
		return nil, err
	}
	for _, a := range live {
		named := func(id string) bool { return slices.Contains(a.BindingIDs, id) }
		if a.Action != ActionFirstDelivery || a.CertificateID != c.ID || a.firstDeliveryOf() != FirstDeliveryOf(c) || !slices.ContainsFunc(left, named) {
			continue
		}
		if disabled, err := a.approverDisabled(ctx, q); err != nil {
			return nil, err
		} else if disabled {
			continue
		}
		out, left = append(out, a), slices.DeleteFunc(left, named)
	}
	if len(out) == 0 || len(left) == 0 {
		return out, nil
	}
	sc.Bindings = left
	if covered, err := standingCovers(ctx, q, live, sc); err != nil || !covered {
		return nil, err
	}
	return out, nil
}

// firstDeliveryPlaces are the places a delivery changes, or none if it needs an
// approval of its own.
func (sc Scope) firstDeliveryPlaces() []string {
	if sc.Action != ActionDeliver || sc.RequireSingleUse || len(sc.SwitchedBindings) != 0 {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(sc.Bindings), func(id string) bool { return slices.Contains(sc.Untouched, id) })
}

// FirstDeliveryHelps says whether the delivery is approved once the first
// delivery to these places is. If not, nobody is asked for that.
func (s *Service) FirstDeliveryHelps(ctx context.Context, q store.Querier, sc Scope, places []string) (bool, error) {
	left := sc.firstDeliveryPlaces()
	if len(left) == 0 {
		return false, nil
	}
	if sc.Bindings = slices.DeleteFunc(left, func(id string) bool { return slices.Contains(places, id) }); len(sc.Bindings) == 0 {
		return true, nil
	}
	live, err := s.active(ctx, q)
	if err != nil {
		return false, err
	}
	return standingCovers(ctx, q, live, sc)
}

func standingCovers(ctx context.Context, q store.Querier, live []Approval, sc Scope) (bool, error) {
	for _, a := range live {
		if covers, err := a.coversCurrent(ctx, q, sc); err != nil || covers {
			return covers, err
		}
	}
	return false, nil
}

// spentFirstDelivery says whether the places of a job that ran on first
// delivery approvals are still covered. A place it only shares with them needs
// its standing approval for as long as the job works.
func (s *Service) spentFirstDelivery(ctx context.Context, q store.Querier, jobID string, places []string, sc Scope) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE action=? AND state='used' AND used_by=?`, ActionFirstDelivery, jobID)
	if err != nil {
		return false, err
	}
	spent, err := collect(rows)
	if err != nil {
		return false, err
	}
	sc.Bindings = slices.DeleteFunc(slices.Clone(places), func(id string) bool {
		return slices.ContainsFunc(spent, func(a Approval) bool { return slices.Contains(a.BindingIDs, id) })
	})
	if len(sc.Bindings) == 0 {
		return true, nil
	}
	live, err := s.active(ctx, q)
	if err != nil {
		return false, fmt.Errorf("read the standing approvals: %w", err)
	}
	return standingCovers(ctx, q, live, sc)
}
