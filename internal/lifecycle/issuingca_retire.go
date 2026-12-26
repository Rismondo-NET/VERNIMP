package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// IssuingRetirement is what only a VERNIMP CA has to say before it is retired.
type IssuingRetirement struct {
	Kind       string    // root or subordinate
	Generation int       // of its newest certificate
	NotAfter   time.Time // it publishes its certificates and lists until then
	Production bool      // an approval has to name it
	Restored   bool      // it can have signed certificates that VERNIMP does not know
	// Holds has to move or end first. Every item is there, not only the first.
	Holds []store.CAUser
	// Losing are the valid certificates whose key is outside VERNIMP. They stay
	// valid and hold nothing, but this CA does not renew them any more.
	Losing []store.ProfileCertificate
	// Unsigned are requests that nobody signed yet. They hold nothing either.
	Unsigned    []store.CAUser
	Unpublished []UnpublishedGeneration
}

// UnpublishedGeneration is a valid certificate of a CA whose address another CA
// certificate uses now. The retirement does not take it back.
type UnpublishedGeneration struct {
	Generation   int       `json:"generation"`
	SerialNumber string    `json:"serialNumber"`
	NotAfter     time.Time `json:"notAfter"`
	IssuerURL    string    `json:"issuerUrl"`
	CRLURL       string    `json:"crlUrl"`
}

// issuingCARetirement reads what still depends on a VERNIMP CA.
func (s *Service) issuingCARetirement(ctx context.Context, tx *sql.Tx, ca store.CAProfile) (ProfileRetirement, error) {
	var out ProfileRetirement
	now := s.Clock.Now()
	end, err := store.GetIssuingCAEnd(ctx, tx, ca.ID, now)
	if errors.Is(err, store.ErrNotFound) {
		return out, conflictf("%s was never active, so there is nothing to retire. Discard it instead", ca.Name)
	}
	if err != nil {
		return out, err
	}
	scope, err := s.issuingRetirementScope(ctx, tx, ca)
	if err != nil {
		return out, err
	}
	found := &IssuingRetirement{Generation: end.Newest, NotAfter: end.PublishedUntil, Production: scope.CAProduction || ca.Environment == store.EnvProduction}
	out.Issuing = found
	if found.Unpublished, err = unpublishedGenerations(end); err != nil {
		return out, err
	}
	if found.Restored, err = store.IssuingCARestored(ctx, tx, ca.ID); err != nil {
		return out, err
	}
	if found.Kind, err = store.IssuingCAKind(ctx, tx, ca.ID); err != nil {
		return out, err
	}
	if found.Holds, err = store.HoldersOfIssuingCA(ctx, tx, ca.ID, now); err != nil {
		return out, err
	}
	if found.Losing, err = store.ValidOutsideCertificates(ctx, tx, ca.ID, now); err != nil {
		return out, err
	}
	if found.Unsigned, err = store.UnsignedRequests(ctx, tx, ca.ID, now); err != nil {
		return out, err
	}
	for _, grant := range s.RequestPolicy.Preauthorized {
		if grant.CAProfileID == ca.ID {
			found.Holds = append(found.Holds, store.CAUser{Need: "rule", Name: grant.DNSName})
		}
	}
	if err := s.checkRestoreIn(ctx, tx); errors.Is(err, ErrConflict) {
		found.Holds = append(found.Holds, store.CAUser{Need: NeedWork, Name: sentence(strings.TrimPrefix(err.Error(), ErrConflict.Error()+": "))})
	} else if err != nil {
		return out, err
	}
	approvals, err := store.ProfileApprovals(ctx, tx, "ca_profile", ca.ID, now)
	if err != nil {
		return out, err
	}
	for _, a := range approvals {
		if !a.OfCertificate && !slices.Contains(retirementIgnores, a.Action) {
			found.Holds = append(found.Holds, store.CAUser{Need: "approval", ID: a.ID, Name: a.Action})
		}
	}
	if len(found.Holds) != 0 {
		out.Need, out.Reason = found.Holds[0].Need, holdsReason(ca.Name, found.Holds)
	}
	return out, nil
}

// retirementIgnores are the approvals that do not hold a CA: the one for the
// retirement itself, one to change what it issues, those for its root on computers, which stays possible, and
// the grants that are named with their enrollment profile. An approval that
// names only a certificate does not hold it either. If VERNIMP renews that
// certificate, the certificate itself holds the CA.
var retirementIgnores = []string{approval.ActionCARetire, approval.ActionCAPolicyChange, approval.ActionTrustRoot, approval.ActionUntrustRoot, approval.ActionACMEEnroll, approval.ActionSCEPEnroll}

// issuingRetirementScope names the CA. Like a revocation it needs an approval
// also when the trust anchors of a lab CA now belong to production.
func (s *Service) issuingRetirementScope(ctx context.Context, q store.Querier, ca store.CAProfile) (approval.Scope, error) {
	production, err := s.anchorsNowProduction(ctx, q, ca)
	return approval.Scope{Action: approval.ActionCARetire, CAProfile: ca.ID, CAProduction: production}, err
}

// anchorsNowProduction is true for a VERNIMP CA whose recorded environment no
// longer fits its trust anchors.
func (s *Service) anchorsNowProduction(ctx context.Context, q store.Querier, ca store.CAProfile) (bool, error) {
	err := s.Environments.CheckCAProfile(ctx, q, ca)
	if ca.Source == store.CASourceVernimp && errors.Is(err, authz.ErrEnvironment) {
		return true, nil
	}
	return false, err
}

func (s *Service) retirementPreview(ctx context.Context, q store.Querier, id string) (approval.Scope, error) {
	ca, err := store.CAForWork(ctx, q, id)
	switch {
	case errors.Is(err, store.ErrNotFound) || err == nil && ca.Source != store.CASourceVernimp:
		return approval.Scope{}, invalid("choose a VERNIMP CA")
	case errors.As(err, new(*store.RetiredError)):
		return approval.Scope{}, conflictf("%v", err)
	case err != nil:
		return approval.Scope{}, err
	}
	return s.issuingRetirementScope(ctx, q, ca)
}

// retireIssuingCA runs in the transaction that found nothing in the way, so an
// order, an activation or a new profile comes before it or is refused. An alert
// about a list that was not published stays open: the list goes on.
func (a Acting) retireIssuingCA(ctx context.Context, tx *sql.Tx, id string, found *IssuingRetirement, detail map[string]any) error {
	s := a.s
	ca, err := store.GetCAProfile(ctx, tx, id)
	if err != nil {
		return err
	}
	scope, err := s.issuingRetirementScope(ctx, tx, ca)
	if err != nil {
		return err
	}
	if _, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "ca_profile:"+id); err != nil {
		return err
	}
	for _, condition := range []string{cause.IssuingCAExpiring, cause.IssuingCAExpiryCheckFailed} {
		if err := s.Audit.CloseAlertWithReason(ctx, tx, "ca_profile", id, condition, "CA retired"); err != nil {
			return err
		}
	}
	detail["kind"], detail["generation"], detail["not_after"] = found.Kind, found.Generation, found.NotAfter.UTC().Format(time.RFC3339)
	detail["valid_certificates_without_renewal"], detail["unsigned_requests"] = len(found.Losing), len(found.Unsigned)
	if len(found.Unpublished) != 0 {
		detail["address_in_use_elsewhere"] = found.Unpublished
	}
	return store.RetireIssuingCA(ctx, tx, id, s.Clock.Now())
}

// issuingCATx is a transaction that gives a VERNIMP CA a certificate or a key.
// A retired CA never gets another one.
func (s *Service) issuingCATx(ctx context.Context, id string, change func(*sql.Tx) error) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := checkProfilesInUse(ctx, tx, id, nil); err != nil {
			return err
		}
		return change(tx)
	})
}

var holdWords = map[string][2]string{
	NeedCertificates: {"the certificate", "the certificates"},
	"acme":           {"the ACME profile", "the ACME profiles"},
	"scep":           {"the SCEP or EST profile", "the SCEP or EST profiles"},
	NeedTeam:         {"the team", "the teams"},
	"setup":          {"the unfinished setup of", "the unfinished setups of"},
	NeedReissue:      {"the replacement of certificates with", "the replacements of certificates with"},
	"request":        {"the certificate request", "the certificate requests"},
	"rule":           {"the server request rule for", "the server request rules for"},
}

// holdsReason names everything that is in the way in one answer.
func holdsReason(ca string, holds []store.CAUser) string {
	var parts, more []string
	for i := 0; i < len(holds); {
		need, names := holds[i].Need, []string(nil)
		for ; i < len(holds) && holds[i].Need == need; i++ {
			names = append(names, holds[i].Name)
		}
		switch words, ok := holdWords[need]; {
		case ok && len(names) == 1:
			parts = append(parts, words[0]+" "+names[0])
		case ok:
			parts = append(parts, words[1]+" "+someOf(names))
		case need == store.IssuingDraftRenewal:
			parts = append(parts, "its prepared renewal")
		case need == "job":
			parts = append(parts, countOf(len(names), "unfinished job", "unfinished jobs"))
		case need == "approval":
			parts = append(parts, countOf(len(names), "open approval", "open approvals"))
		default:
			more = append(more, names...)
		}
	}
	if len(parts) != 0 {
		more = append([]string{ca + " is still in use by " + strings.Join(parts, "; ") + ". Move or end these first."}, more...)
	}
	return strings.Join(more, " ")
}

// describeRetired adds what stays of a retired CA. It has no active generation,
// and the request that a subordinate keeps waits for nothing.
func (s *Service) describeRetired(ctx context.Context, q store.Querier, ca store.CAProfile, info *IssuingCA) error {
	end, err := store.GetIssuingCAEnd(ctx, q, ca.ID, s.Clock.Now())
	if err != nil {
		return err
	}
	info.Status, info.RetiredAt, info.NotAfter, info.PendingGeneration = "retired", &ca.Retired, &end.PublishedUntil, 0
	if info.Unpublished, err = unpublishedGenerations(end); err != nil {
		return err
	}
	info.Restored, err = store.IssuingCARestored(ctx, q, ca.ID)
	return err
}

func unpublishedGenerations(end store.IssuingCAEnd) ([]UnpublishedGeneration, error) {
	var out []UnpublishedGeneration
	for _, g := range end.Unpublished {
		serial, err := serialNumber(g.CertDER)
		if err != nil {
			return nil, err
		}
		out = append(out, UnpublishedGeneration{g.Generation, serial, g.NotAfter, g.IssuerURL, g.CRLURL})
	}
	return out, nil
}

// serialNumber is how a parent CA names a certificate, in hexadecimal.
func serialNumber(der []byte) (string, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	return cert.SerialNumber.Text(16), nil
}
