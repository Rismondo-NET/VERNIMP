package lifecycle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// An adapter can describe effects outside the requested place even before
// there is a certificate to deliver. These words never enter approval.Scope.
type deliveryReviewer interface {
	DeliveryNotice(kind string, names, earlier, alsoHere []string, seen workerchan.ServiceInspection, now time.Time, services bool) string
}

type deliveryReview struct {
	note func(adapter, connection, kind string, services bool) (string, error)
	// general has the text without the services of the computer for each note.
	general map[string]string
}

// A service can look at the common name even when there are DNS SANs. Use
// the selected version where known, otherwise the names of the next order.
func deliveryNames(c store.Certificate, pem string) []string {
	if pem != "" {
		if leaf, err := pki.ParseCertificatesPEM([]byte(pem)); err == nil && len(leaf) > 0 {
			return append(slices.Clone(leaf[0].DNSNames), leaf[0].Subject.CommonName)
		}
	}
	if c.Identity != nil && c.Identity.CommonName != "" {
		return append(slices.Clone(c.Names), c.Identity.CommonName)
	}
	return c.Names
}

func (review deliveryReview) add(notes *[]string, adapter, connection, kind, system string) error {
	note, err := review.note(adapter, connection, kind, true)
	if note == "" || err != nil {
		return err
	}
	general, err := review.note(adapter, connection, kind, false)
	if err != nil {
		return err
	}
	if system != "" {
		note, general = system+" — "+note, system+" — "+general
	}
	review.general[note] = general
	if !slices.Contains(*notes, note) {
		*notes = append(*notes, note)
	}
	return nil
}

// forTeam keeps the warning. What else runs on a computer is not the business
// of a team: its members cannot open the inventory either.
func (review deliveryReview) forTeam(notes []string) (out []string) {
	for _, note := range notes {
		if general := review.general[note]; !slices.Contains(out, general) {
			out = append(out, general)
		}
	}
	return out
}

// earlierVersions are the fingerprints of the versions of a certificate other
// than the delivered one. A service that still uses one can take the new one,
// but only by its names: a version with a name that is not among the names
// being delivered does not count. A leaf that cannot be read counts.
func earlierVersions(ctx context.Context, db store.Querier, certificateID, delivered string, names []string) ([]string, error) {
	if certificateID == "" {
		return nil, nil
	}
	all, err := store.ListVersions(ctx, db, certificateID)
	var out []string
	for _, v := range all {
		if v.ID != delivered && namesCover(names, v.LeafPEM) {
			out = append(out, v.Fingerprint)
		}
	}
	return out, err
}

func namesCover(names []string, leafPEM string) bool {
	leaf, err := pki.ParseCertificatesPEM([]byte(leafPEM))
	if err != nil || len(leaf) == 0 {
		return true
	}
	own := slices.Clone(leaf[0].DNSNames)
	if cn := leaf[0].Subject.CommonName; cn != "" {
		own = append(own, cn)
	}
	for _, n := range own {
		if !slices.ContainsFunc(names, func(m string) bool {
			return strings.EqualFold(strings.TrimSuffix(m, "."), strings.TrimSuffix(n, "."))
		}) {
			return false
		}
	}
	return true
}

// One inspection per connection, within the caller's tenant and snapshot. The
// kinds of the places of the certificate on each connection tell whether one
// of them already manages the change.
func (s *Service) deliveryReview(ctx context.Context, db store.Querier, certificateID string, names, earlier []string) deliveryReview {
	seen := map[string]workerchan.ServiceInspection{}
	var kinds map[string][]string
	now := s.Clock.Now()
	return deliveryReview{general: map[string]string{}, note: func(adapter, connection, kind string, services bool) (string, error) {
		a, _ := s.Adapters.Get(adapter)
		reviewer, ok := a.(deliveryReviewer)
		if !ok {
			return "", nil
		}
		report, ok := seen[connection]
		if !ok {
			var err error
			report, err = workerchan.LastServiceInspection(ctx, db, connection)
			if errors.Is(err, workerchan.ErrServiceReport) {
				// A warning must not stop the delivery that it is about.
				s.Log.Warn("last inspection of a computer cannot be read", "connection", connection, "error", err)
			} else if err != nil {
				return "", err
			}
			seen[connection] = report
		}
		if kinds == nil && certificateID != "" {
			bindings, err := store.ListCertificateBindings(ctx, db, certificateID)
			if err != nil {
				return "", err
			}
			kinds = map[string][]string{}
			for _, b := range bindings {
				kinds[b.ConnectionProfileID] = append(kinds[b.ConnectionProfileID], b.Kind)
			}
		}
		return reviewer.DeliveryNotice(kind, names, earlier, kinds[connection], report, now, services), nil
	}}
}

// ApprovalDeliveryNotices also covers confirmations without a full preview,
// for instance when no inspection has read the selected binding yet.
func (s *Service) ApprovalDeliveryNotices(ctx context.Context, q ApprovalQuestion, sc approval.Scope, targets []approval.ReissueTarget) (notes []string, err error) {
	switch q.Action {
	case approval.ActionPair:
		if !q.FirstDelivery && q.BindingID == "" {
			return nil, nil
		}
	case approval.ActionDeliver, approval.ActionFirstDelivery, approval.ActionIssue, approval.ActionReissueDeliver:
	default:
		return nil, nil
	}
	db := s.DB.SQL()
	c, err := store.GetCertificate(ctx, db, q.CertificateID)
	if err != nil {
		return nil, err
	}
	var pem, delivered string
	if (q.Action == approval.ActionDeliver || q.Action == approval.ActionPair && q.BindingID != "") && q.VersionID != "" {
		// An older version can predate a change to the requested names.
		if v, err := store.GetVersion(ctx, db, q.VersionID); err == nil && v.CertificateID == c.ID {
			pem, delivered = v.LeafPEM, v.ID
		}
	}
	names := deliveryNames(c, pem)
	earlier, err := earlierVersions(ctx, db, c.ID, delivered, names)
	if err != nil {
		return nil, err
	}
	review := s.deliveryReview(ctx, db, c.ID, names, earlier)
	if !authz.VisibleOwner(ctx, "") {
		defer func() { notes = review.forTeam(notes) }()
	}
	if q.Action == approval.ActionPair {
		cn, err := store.GetConsumer(ctx, db, q.ConsumerID)
		if err != nil {
			return nil, err
		}
		err = review.add(&notes, cn.Adapter, cn.ConnectionProfileID, sc.PairKind, "")
		return notes, err
	}
	pairs, err := certificatePairings(ctx, db, []string{c.ID})
	if err != nil {
		return nil, err
	}
	for _, pair := range pairs[c.ID] {
		cn := pair.consumer
		if !authz.VisibleOwner(ctx, cn.OwnerTeamID) || sc.Consumer != "" && sc.Consumer != cn.ID {
			continue
		}
		system := cn.Name
		if sc.Consumer != "" {
			system = ""
		}
		for _, b := range pair.bindings {
			if sc.Consumer != "" && !slices.Contains(sc.Bindings, b.ID) {
				continue
			}
			if q.Action == approval.ActionReissueDeliver && !slices.ContainsFunc(targets, func(t approval.ReissueTarget) bool {
				return t.ConsumerID == cn.ID && slices.Contains(t.BindingIDs, b.ID)
			}) {
				continue
			}
			if err := review.add(&notes, cn.Adapter, cn.ConnectionProfileID, b.Kind, system); err != nil {
				return nil, err
			}
		}
	}
	return notes, nil
}
