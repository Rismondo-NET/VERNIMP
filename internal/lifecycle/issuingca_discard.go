package lifecycle

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// IssuingCADraftReview says what discarding a draft deletes, or what is in
// the way.
type IssuingCADraftReview struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`  // root or subordinate
	Draft       string `json:"draft"` // ca or renewal
	Generation  int    `json:"generation"`
	Fingerprint string `json:"fingerprint"` // empty while a root has no key yet
	DeletesKey  bool   `json:"deletesKey"`  // false without a key, or when something else uses it
	Templates   int    `json:"templates"`   // templates that a person added; they go too
	Backups     bool   `json:"backups"`     // a backup was made since the CA or its request was recorded
	Restored    bool   `json:"restored"`    // the server went back to a backup or undid an update since, so it may have been activated in between
	Review      string `json:"review"`      // stands for everything above; a discard sends it back
	Ready       bool   `json:"ready"`
	Need        string `json:"need,omitempty"`
	Reason      string `json:"reason,omitempty"`
	ObjectID    string `json:"objectId,omitempty"` // the first object that needs the draft
}

type DiscardIssuingDraft struct {
	Review string `json:"review"` // of the answer that the person saw
	// NeverActivatedAcrossRestores confirms, after any restore or undone update,
	// that this draft or renewal was never activated at any time, including before any restore.
	NeverActivatedAcrossRestores bool `json:"neverActivatedAcrossRestores,omitempty"`
	// NotSignedByParent confirms, for a subordinate CA draft or renewal, that
	// no parent CA has signed its certificate request.
	NotSignedByParent bool `json:"notSignedByParent,omitempty"`
}

// ReviewIssuingCADraft changes nothing.
func (a Acting) ReviewIssuingCADraft(ctx context.Context, id string) (IssuingCADraftReview, error) {
	if err := a.allow(authz.Manage); err != nil {
		return IssuingCADraftReview{}, err
	}
	return a.issuingCADraft(ctx, id, nil)
}

// DiscardIssuingCADraft deletes a CA that was never active, or the prepared
// renewal of an active one, together with its key.
func (a Acting) DiscardIssuingCADraft(ctx context.Context, id string, in DiscardIssuingDraft) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	found, err := a.issuingCADraft(ctx, id, func(tx *sql.Tx, found IssuingCADraftReview, draft store.IssuingCADraft) error {
		if !found.Ready {
			return conflictf("%s", found.Reason)
		}
		if in.Review != found.Review {
			return conflictf("%s changed since you opened this question. Review it again", found.Name)
		}
		if err := checkDiscardConfirmation(found, in); err != nil {
			return err
		}
		if found.Draft == store.IssuingDraftCA {
			if _, err := s.Audit.CloseRemovedObject(ctx, tx, "ca_profile", id, found.Name); err != nil {
				return err
			}
		}
		keyDeleted, err := store.DiscardIssuingCADraft(ctx, tx, id, draft)
		if err != nil {
			return err
		}
		detail := map[string]any{"name": found.Name, "kind": found.Kind, "draft": found.Draft, "generation": found.Generation,
			"fingerprint": found.Fingerprint, "key_deleted": keyDeleted}
		if found.Restored {
			detail["confirmed_never_activated_across_restores"] = true
		}
		if found.Kind == store.IssuingSubordinate {
			detail["confirmed_not_signed_by_parent"] = true
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "issuing_ca.draft_discarded", ObjectType: "ca_profile", ObjectID: id,
			Detail: detail})
	})
	if err == nil && found.Draft == store.IssuingDraftCA {
		s.Addresses.Withdraw(ctx, store.RouteIssuingCA, store.PublicIDDigest(id))
	}
	return err
}

// issuingCADraft reads the draft and what needs it. The change, if there is
// one, runs in the same transaction, so an activation comes before or after.
func (a Acting) issuingCADraft(ctx context.Context, id string, change func(*sql.Tx, IssuingCADraftReview, store.IssuingCADraft) error) (IssuingCADraftReview, error) {
	var found IssuingCADraftReview
	if approval.IsMCP(ctx) {
		return found, authz.ErrRole
	}
	s := a.s
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		ca, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if ca.Source != store.CASourceVernimp {
			return conflictf("%s is not a VERNIMP CA. Delete or retire it in the list of certificate authorities", ca.Name)
		}
		found.Name = ca.Name
		if found.Kind, err = store.IssuingCAKind(ctx, tx, id); err != nil {
			return err
		}
		draft, err := store.GetIssuingCADraft(ctx, tx, id)
		if err != nil {
			return err
		}
		if draft.Kind == "" {
			return conflictf("%s was activated and has no renewal that waits. Only a CA or a renewal that was never active can be discarded", ca.Name)
		}
		found.Draft, found.Generation = draft.Kind, draft.Generation
		if found.Fingerprint, err = draftFingerprint(found.Kind, draft.Public); err != nil {
			return err
		}
		if found.DeletesKey, err = store.IssuingKeyOnlyInDraft(ctx, tx, draft.KeySecretID); err != nil {
			return err
		}
		past, err := store.GetIssuingCADraftPast(ctx, tx, id)
		if err != nil {
			return err
		}
		found.Backups, found.Restored = past.Saved, len(past.Restores) > 0
		if err := s.issuingDraftNeed(ctx, tx, id, &found); err != nil {
			return err
		}
		found.Ready = found.Need == ""
		if found.Review, err = draftReview(ctx, tx, id, found, draft, past); err != nil {
			return err
		}
		if change == nil {
			return nil
		}
		return change(tx, found, draft)
	})
	return found, err
}

// checkDiscardConfirmation requires explicit confirmation of every fact this
// server cannot observe: activation during intervals lost to any restore or
// undone update, and whether a parent CA has signed a subordinate request.
func checkDiscardConfirmation(found IssuingCADraftReview, in DiscardIssuingDraft) error {
	what := "draft"
	if found.Draft == store.IssuingDraftRenewal {
		what = "renewal"
	}
	sub := found.Kind == store.IssuingSubordinate
	switch {
	case found.Restored && sub && (!in.NeverActivatedAcrossRestores || !in.NotSignedByParent):
		return conflictf("this server was restored from a backup, or an update was undone. Confirm that this %s was never activated and no parent CA has signed its request, not even before a restore", what)
	case found.Restored && !in.NeverActivatedAcrossRestores:
		return conflictf("this server was restored from a backup, or an update was undone. Confirm that this %s was never activated, not even before a restore", what)
	case sub && !in.NotSignedByParent:
		return conflictf("this server cannot know whether a parent CA has signed this request. Confirm that no parent CA has signed it")
	default:
		return nil
	}
}

// draftReview is one value for all that a person decides on: the answer they
// see, which preparation it is about, the templates that go and every restore
// since. Another preparation can have the same request, and another restore
// the same answer.
func draftReview(ctx context.Context, tx *sql.Tx, id string, found IssuingCADraftReview, draft store.IssuingCADraft, past store.IssuingCADraftPast) (string, error) {
	seen := struct {
		Found     IssuingCADraftReview
		Key       string
		Past      store.IssuingCADraftPast
		Templates []string
	}{Found: found, Key: draft.KeySecretID, Past: past}
	if found.Draft == store.IssuingDraftCA {
		var err error
		if seen.Templates, err = store.CurrentTemplateVersions(ctx, tx, id); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(seen)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// draftFingerprint is the SHA-256 of a request, or the fingerprint of the
// certificate that a root prepared for itself.
func draftFingerprint(kind string, public []byte) (string, error) {
	switch {
	case len(public) == 0:
		return "", nil
	case kind == store.IssuingRoot:
		cert, err := x509.ParseCertificate(public)
		if err != nil {
			return "", err
		}
		return pki.Fingerprint(cert), nil
	default:
		sum := sha256.Sum256(public)
		return hex.EncodeToString(sum[:]), nil
	}
}

// issuingDraftNeed fills in the first thing that needs the draft. The active
// CA of a renewal keeps everything that names it.
func (s *Service) issuingDraftNeed(ctx context.Context, tx *sql.Tx, id string, found *IssuingCADraftReview) error {
	if found.Draft == store.IssuingDraftRenewal {
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return heldDraft(found, err)
		}
		return s.draftApproval(ctx, tx, id, found)
	}
	users, err := store.UsersOfCA(ctx, tx, id)
	if err != nil {
		return err
	}
	if len(users) != 0 {
		first := users[0]
		var names []string
		for _, u := range users {
			if u.Need == first.Need {
				names = append(names, u.Name)
			}
		}
		found.Need, found.ObjectID, found.Reason = first.Need, first.ID, draftUserReason(first.Need, names)
		return nil
	}
	if err := s.draftApproval(ctx, tx, id, found); err != nil || found.Need != "" {
		return err
	}
	work, err := s.profileWork(ctx, tx, "ca_profile", id)
	if err != nil {
		return err
	}
	if work.Need != "" {
		found.Need, found.ObjectID, found.Reason = NeedWork, work.JobID, sentence(work.Reason)
		return nil
	}
	found.Templates, err = store.CountOwnTemplates(ctx, tx, id)
	return err
}

func (s *Service) draftApproval(ctx context.Context, tx *sql.Tx, id string, found *IssuingCADraftReview) error {
	held, err := store.CAActivationApproved(ctx, tx, id, s.Clock.Now())
	if err == nil && held {
		found.Need, found.Reason = "approval", "An approval to activate it is still open. Revoke the approval first."
	}
	return err
}

func heldDraft(found *IssuingCADraftReview, err error) error {
	if !errors.Is(err, ErrConflict) {
		return err
	}
	found.Need, found.Reason = NeedWork, sentence(strings.TrimPrefix(err.Error(), ErrConflict.Error()+": "))
	return nil
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.TrimSuffix(s[1:], ".") + "."
}

func draftUserReason(need string, names []string) string {
	some, one := someOf(names), len(names) == 1
	pick := func(singular, plural string) string {
		if one {
			return singular
		}
		return plural
	}
	switch need {
	case NeedCertificates:
		return fmt.Sprintf(pick("The certificate %s is set to come from this CA. Choose another CA for it or delete it first.",
			"These certificates are set to come from this CA: %s. Choose another CA for them or delete them first."), some)
	case "archived":
		return fmt.Sprintf(pick("The history of the removed certificate %s names this CA, so the draft has to stay.",
			"The history of removed certificates names this CA, so the draft has to stay: %s."), some)
	case "acme":
		return fmt.Sprintf(pick("The ACME profile %s issues from this CA, so the CA has to stay.", "These ACME profiles issue from this CA, so it has to stay: %s."), some)
	case "scep":
		return fmt.Sprintf(pick("The SCEP or EST profile %s issues from this CA, so the CA has to stay.", "These SCEP or EST profiles issue from this CA, so it has to stay: %s."), some)
	case NeedTeam:
		return fmt.Sprintf(pick("The team %s may use this CA. Remove the CA from the team first.", "These teams may use this CA: %s. Remove the CA from them first."), some)
	case "setup":
		return fmt.Sprintf(pick("The setup of %s that is not finished names this CA. Choose another CA there or discard that setup first.",
			"These setups are not finished and name this CA: %s. Choose another CA there or discard them first."), some)
	default:
		return "Past certificates or orders name this CA, so the draft has to stay."
	}
}
