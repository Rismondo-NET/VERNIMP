package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// policyUser is a prospect and, for a certificate that VERNIMP renews, that
// certificate and the moment at which its next renewal is reviewed.
type policyUser struct {
	issuingca.Prospect
	renews *store.Certificate
	at     time.Time
}

// caPolicyEffects names everything whose next certificate is refused or another
// one. It knows no rule of its own: it asks the CA to decide each order under
// both policies, as it does when it signs. What the CA refuses already is no
// effect of this change, and neither is a renewal that waits already.
func (s *Service) caPolicyEffects(ctx context.Context, tx *sql.Tx, ca store.CAProfile, next issuingca.Policy) ([]CAPolicyEffect, error) {
	review, err := s.IssuingCA.ReviewPolicy(ctx, tx, ca.ID, next)
	if err != nil {
		return nil, err
	}
	share, err := store.GetPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	users, err := s.policyUsers(ctx, tx, ca, share.RenewalShare)
	if err != nil {
		return nil, err
	}
	out := []CAPolicyEffect{}
	for _, u := range users {
		effect, text, before, after, err := policyEffect(ctx, tx, review, u.Prospect)
		if err != nil {
			return nil, err
		}
		if effect == PolicyChanges && u.renews != nil {
			text += renewalChange(*u.renews, before, after, share.RenewalShare, u.at)
		}
		if effect != "" {
			out = append(out, CAPolicyEffect{u.Kind, u.ID, u.ItemID, u.Name, effect, text})
		}
	}
	return out, nil
}

// policyUsers are all whose orders the CA will be asked to sign.
func (s *Service) policyUsers(ctx context.Context, tx *sql.Tx, ca store.CAProfile, share int) ([]policyUser, error) {
	now := s.Clock.Now()
	var out []policyUser
	list, err := store.ListCertificateTemplates(ctx, tx, ca.ID)
	if err != nil {
		return nil, err
	}
	for _, t := range list {
		if !t.Disabled {
			out = append(out, policyUser{Prospect: issuingca.Prospect{Kind: "template", ID: t.ID, Name: t.Name, Asks: []issuingca.Ask{{Order: issuingca.TemplateOrder(t.Policy)}}}})
		}
	}
	clients, err := acmeserver.PolicyUsers(ctx, tx, ca.ID, now)
	if err != nil {
		return nil, err
	}
	devices, err := scep.PolicyUsers(ctx, tx, ca.ID)
	if err != nil {
		return nil, err
	}
	for _, p := range append(clients, devices...) {
		out = append(out, policyUser{Prospect: p})
	}
	// add takes the certificate as the order will ask for it.
	add := func(kind, id, itemID, name, action string, at time.Time, c store.Certificate, approvals ...string) error {
		if c.CAProfileID != ca.ID {
			return nil
		}
		order, err := issuingca.OrderOf(ctx, tx, c, nil)
		if err != nil {
			return refusedAlready(err)
		}
		u := policyUser{Prospect: issuingca.Prospect{Kind: kind, ID: id, ItemID: itemID, Name: name, Asks: []issuingca.Ask{{Name: name, Order: order.At(action, at)}}}, at: at}
		if u.Versions, err = policyVersionsOf(ctx, tx, approvals); err != nil {
			return err
		}
		if kind == "certificate" {
			u.renews = &c
		}
		out = append(out, u)
		return nil
	}
	renewed, err := store.CertificatesRenewedAtCA(ctx, tx, ca.ID)
	if err != nil {
		return nil, err
	}
	for _, c := range renewed {
		var approvals []string
		if c.Environment == store.EnvProduction || ca.Environment == store.EnvProduction {
			grants, err := s.Approvals.StandingFor(ctx, tx, c.ID)
			if err != nil {
				return nil, err
			}
			for _, g := range grants {
				if slices.Contains(g.Actions, approval.ActionRenew) {
					approvals = append(approvals, g.ID)
				}
			}
		}
		action, at := approval.ActionIssue, now
		v, err := store.LatestVersion(ctx, tx, c.ID)
		if err == nil {
			ordered, err := orderedAt(ctx, tx, v)
			if err != nil {
				return nil, err
			}
			f := renewalFacts{cas: map[string]store.CAProfile{ca.ID: ca}, ordered: map[string]time.Time{v.ID: ordered}}
			plan := f.dated(c, v, share, f.evidence(v, now))
			action, at = approval.ActionRenew, later(plan.OrderAt(), now)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err := add("certificate", c.ID, "", c.Name, action, at, c, approvals...); err != nil {
			return nil, err
		}
	}
	if err := s.openOrders(ctx, tx, func(c store.Certificate, itemID, action, granted string) error {
		return add("order", c.ID, itemID, c.Name, action, now, c, granted)
	}); err != nil {
		return nil, err
	}
	requests, err := store.OpenRequests(ctx, tx, ca.ID)
	if err != nil {
		return nil, err
	}
	for _, r := range requests {
		c, err := store.GetCertificate(ctx, tx, r.Input.CertificateID)
		if errors.Is(err, store.ErrNotFound) {
			in := r.Input
			c = store.Certificate{Name: in.CertificateName, CAProfileID: in.CAProfileID, KeyPolicy: in.KeyPolicy}
			if err := certificateIdentity(CertificateInput{Names: in.Names, TemplateID: in.TemplateID, TemplateVersionID: in.TemplateVersionID}, ca, &c); err != nil {
				if err := refusedAlready(err); err != nil {
					return nil, err
				}
				continue
			}
		} else if err != nil {
			return nil, err
		}
		name := r.Input.CertificateName
		if name == "" {
			name = strings.Join(c.Names, ", ")
		}
		action := approval.ActionIssue
		if r.Kind == store.RequestRenew {
			action = approval.ActionForceRenew
		}
		if err := add("request", r.ID, "", name, action, now, c, r.ApprovalID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// openOrders gives every certificate as an order that is not done will ask for
// it: with its pending change, and at the CA that it moves to.
func (s *Service) openOrders(ctx context.Context, tx *sql.Tx, add func(c store.Certificate, itemID, action, approval string) error) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,subject_id,approval_id,COALESCE(json_extract(params,'$.action'),'') FROM jobs j WHERE kind=?1 AND (state IN ('queued','running','needs_attention')
		OR state='failed' AND json_extract(params,'$.'||?2)<>'' AND NOT EXISTS(SELECT 1 FROM jobs later WHERE later.kind=j.kind AND later.subject_id=j.subject_id AND later.rowid>j.rowid))
		ORDER BY rowid`, acme.Kind, store.ChangeParam)
	if err != nil {
		return err
	}
	defer rows.Close()
	var jobs [][4]string
	for rows.Next() {
		var j [4]string
		if err := rows.Scan(&j[0], &j[1], &j[2], &j[3]); err != nil {
			return err
		}
		jobs = append(jobs, j)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, j := range jobs {
		c, err := store.CertificateForJob(ctx, tx, j[1], j[0])
		if err != nil {
			return err
		}
		if err := add(c, j[0], j[3], j[2]); err != nil {
			return err
		}
	}
	reissues, err := store.OpenCAReissues(ctx, tx)
	if err != nil {
		return err
	}
	for _, r := range reissues {
		items, err := store.CAReissueItems(ctx, tx, r.ID)
		if err != nil {
			return err
		}
		targets := reissueTargets{s: s, in: reissueInput(r)}
		for _, i := range items {
			if i.State != store.ReissueItemWaiting {
				continue
			}
			c, err := store.GetCertificate(ctx, tx, i.CertificateID)
			if err != nil {
				return err
			}
			to, err := targets.of(ctx, tx, c.CAProfileID)
			if err != nil {
				return err
			}
			next, _, err := s.reissued(ctx, tx, c, to.ca, r.KeyPolicy)
			if err != nil {
				if err := refusedAlready(err); err != nil {
					return err
				}
				continue
			}
			if err := add(next, i.ID, approval.ActionForceRenew, i.ApprovalID); err != nil {
				return err
			}
		}
	}
	return nil
}

// refusedAlready keeps only an error that is no refusal.
func refusedAlready(err error) error {
	var refused *remote.Error
	if errors.As(err, &refused) {
		return nil
	}
	_, err = refusedFor(err)
	return err
}

func policyVersionsOf(ctx context.Context, tx *sql.Tx, approvals []string) (out []string, err error) {
	for _, id := range approvals {
		var version string
		err := tx.QueryRowContext(ctx, `SELECT ca_policy FROM approvals WHERE id=?`, id).Scan(&version)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if version != "" && !slices.Contains(out, version) {
			out = append(out, version)
		}
	}
	return out, nil
}

const approveAgain = "Its approval keeps the limits from when it was given. Approve it again"

// policyAnswer is what the CA makes of one order under one policy. Whether it
// refuses the order is asked for today. The certificate, and whether the order
// waits for the CA chain, are those of the planned moment.
type policyAnswer struct {
	leaf    issuingca.Leaf
	refused *issuingca.Refusal
	wait    issuingca.ReplacementWait
}

func answerOf(ctx context.Context, q store.Querier, review issuingca.PolicyReview, p issuingca.Policy, version string, o issuingca.Order) (a policyAnswer, err error) {
	if a.leaf, err = review.Sign(ctx, q, p, version, o); errors.As(err, &a.refused) {
		return a, nil
	} else if err != nil {
		return a, err
	}
	planned, wait, err := review.Planned(ctx, q, p, version, o)
	var ended *issuingca.Refusal
	if errors.As(err, &ended) {
		return a, nil // the CA ends before that, under every policy
	}
	a.leaf, a.wait = planned, wait
	return a, err
}

// policyEffect compares what the CA signs under both policies. before and after
// are an example of a certificate that it still issues.
func policyEffect(ctx context.Context, q store.Querier, review issuingca.PolicyReview, u issuingca.Prospect) (effect, text string, before, after issuingca.Leaf, err error) {
	asks, err := review.Asks(ctx, q, u)
	if err != nil {
		return "", "", before, after, err
	}
	versions := u.Versions
	if len(versions) == 0 {
		versions = []string{""}
	}
	sign := func(p issuingca.Policy, version string, ask issuingca.Ask) (policyAnswer, error) {
		return answerOf(ctx, q, review, p, version, ask.Order)
	}
	var lost, still, why []string
	changed, kept, again := "", false, false
	note := func(list *[]string, value string) {
		if !slices.Contains(*list, value) {
			*list = append(*list, value)
		}
	}
	for _, ask := range asks {
		for _, version := range versions {
			was, err1 := sign(review.Current, version, ask)
			is, err2 := sign(review.Next, version, ask)
			// What the CA does by itself, whatever the approval covers.
			wasCA, isCA := was, is
			var err3, err4 error
			if version != "" {
				wasCA, err3 = sign(review.Current, "", ask)
				isCA, err4 = sign(review.Next, "", ask)
			}
			if err := errors.Join(err1, err2, err3, err4); err != nil {
				return "", "", before, after, err
			}
			switch {
			case was.refused != nil:
				kept = kept || wasCA.refused != nil && isCA.refused == nil && is.refused != nil && is.refused.Approval
			case is.refused != nil:
				note(&lost, ask.Title())
				if is.refused.Approval {
					again = true
				} else {
					note(&why, strings.ReplaceAll(is.refused.Say, ask.Name, ask.Title()))
				}
			case is.wait != issuingca.WaitNone && was.wait == issuingca.WaitNone:
				note(&lost, ask.Title())
				note(&why, waitSay(is.wait, was.leaf, is.leaf))
			default:
				note(&still, ask.Title())
				if text := nextCertificate(was.leaf, is.leaf); text == "" {
					kept = kept || wasCA.refused == nil && isCA.refused == nil && nextCertificate(wasCA.leaf, isCA.leaf) != ""
				} else if changed == "" {
					changed, before, after = text, was.leaf, is.leaf
				}
			}
		}
	}
	if len(lost) == 0 {
		switch {
		case changed != "":
			return PolicyChanges, changed, before, after, nil
		case kept:
			return PolicyKeeps, approveAgain + " to use the new ones.", before, after, nil
		}
		return "", "", before, after, nil
	}
	if again {
		note(&why, approveAgain+" after the change.")
	}
	if len(lost) > 1 && !again {
		why = []string{fmt.Sprintf("The CA would not allow %s.", strings.Join(lost, ", "))}
	}
	if len(still) == 0 {
		return PolicyRefuses, strings.Join(why, " "), before, after, nil
	}
	// A name below a wildcard that falls away can stay.
	still = slices.DeleteFunc(still, func(name string) bool {
		_, base, _ := strings.Cut(name, ".")
		return !slices.Contains(lost, "*."+base) || slices.Contains(lost, name)
	})
	if len(still) != 0 {
		why = append(why, fmt.Sprintf("It still allows %s.", strings.Join(still, ", ")))
	}
	if changed != "" {
		why = append(why, changed)
	}
	return PolicyPartly, strings.Join(why, " "), before, after, nil
}

func waitSay(wait issuingca.ReplacementWait, before, after issuingca.Leaf) string {
	if wait == issuingca.WaitSameEnd {
		return "A new certificate would not end later than the current one. Renew the certificate of the CA first."
	}
	if before.ValidFor() > after.ValidFor() {
		return "The CA certificate has too little time left for its renewal window. Renew the certificate of the CA first, or allow a longer validity."
	}
	return "The CA certificate has too little time left for its renewal window. Renew the certificate of the CA first."
}

// nextCertificate says what is another in the next certificate.
func nextCertificate(before, after issuingca.Leaf) string {
	var parts []string
	uses, keys := before.Uses()
	nextUses, nextKeys := after.Uses()
	if !slices.Equal(uses, nextUses) {
		parts = append(parts, "is for "+strings.Join(nextUses, " and "))
	}
	if !slices.Equal(keys, nextKeys) {
		word := "usage"
		if len(nextKeys) > 1 {
			word = "usages"
		}
		parts = append(parts, fmt.Sprintf("has the key %s %s", word, strings.Join(nextKeys, " and ")))
	}
	if days := wholeDays(after); days != wholeDays(before) {
		parts = append(parts, "is valid for "+countOf(days, "day", "days"))
	} else if after.NotAfter.Before(before.NotAfter) {
		parts = append(parts, "ends less than a day earlier")
	} else if after.NotAfter.After(before.NotAfter) {
		parts = append(parts, "ends less than a day later")
	}
	if len(parts) == 0 {
		return ""
	}
	return "The next certificate " + strings.Join(parts, " and ") + "."
}

func wholeDays(l issuingca.Leaf) int { return int(l.NotAfter.Sub(l.NotBefore) / (24 * time.Hour)) }

// renewalChange says when the next certificate renews if the days that were set
// for it no longer fit its validity.
func renewalChange(c store.Certificate, before, after issuingca.Leaf, share int, now time.Time) string {
	plan := func(l issuingca.Leaf) RenewalPlan {
		return renewalFacts{}.dated(c, store.Version{NotBefore: l.NotBefore, NotAfter: l.NotAfter}, share, clockEvidence{ordered: now})
	}
	next := plan(after)
	if !next.OverrideDoesNotFit || plan(before).OverrideDoesNotFit {
		return ""
	}
	days := max(1, int((after.NotAfter.Sub(next.Starts)+12*time.Hour)/(24*time.Hour)))
	return fmt.Sprintf(" It then renews %s before it ends, because %s do not fit.", countOf(days, "day", "days"), countOf(c.RenewBeforeDays, "day", "days"))
}
