package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RetireDNSProfile ends the use of a DNS profile for good. It deletes the
// stored credential and keeps the profile for the history. It calls nobody.
// removedRecords are the DNS records that a person removed at the provider,
// because the stored credential could not be opened any more.
func (a Acting) RetireDNSProfile(ctx context.Context, id, confirmName string, removedRecords []TXTRecord) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.retireProfile(ctx, "dns_profile", id, confirmName, removedRecords)
}

// RetireCAProfile ends the use of a CA for good. The account of an ACME CA stays
// registered there; VERNIMP deletes its key. A VERNIMP CA signs nothing more. It
// keeps its key, for its revocation list.
func (a Acting) RetireCAProfile(ctx context.Context, id, confirmName string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.retireProfile(ctx, "ca_profile", id, confirmName, nil)
}

// What a CA or DNS profile is still needed for.
const (
	NeedCertificates = "certificates" // certificates renew with it
	NeedEnrollment   = "enrollment"   // a SCEP or EST profile uses it
	NeedTeam         = "team"
	NeedReissue      = "reissue"
	NeedRevocation   = "revocation" // valid certificates can only be revoked with its account
	NeedRecord       = "dns_record" // a record only this profile can remove
	NeedWork         = "work"       // jobs, requests, tests or approvals
)

// ProfileRetirement says whether a profile can be retired now, and otherwise
// what still needs it.
type ProfileRetirement struct {
	Name         string
	Need         string // empty when the profile can be retired
	Reason       string
	Certificates []store.ProfileCertificate
	JobID        string // the job to open, if one is in the way
	// Records are left DNS records that a person has to remove, because the
	// stored credential cannot be opened.
	Records []TXTRecord
	Issuing *IssuingRetirement // only for a VERNIMP CA
}

// TXTRecord is one record at a DNS provider. Another one can have its name.
type TXTRecord struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Summary is Reason without the names of several certificates, for a view that
// lists them.
func (r ProfileRetirement) Summary() string {
	if len(r.Certificates) < 2 {
		return r.Reason
	}
	return strings.Replace(r.Reason, ": "+someOf(certificateNamesOf(r.Certificates))+".", ".", 1)
}

// ReviewDNSProfileRetirement changes nothing.
func (a Acting) ReviewDNSProfileRetirement(ctx context.Context, id string) (ProfileRetirement, error) {
	if err := a.allow(authz.Manage); err != nil {
		return ProfileRetirement{}, err
	}
	return a.retirement(ctx, "dns_profile", id, nil, nil)
}

// ReviewCAProfileRetirement changes nothing.
func (a Acting) ReviewCAProfileRetirement(ctx context.Context, id string) (ProfileRetirement, error) {
	if err := a.allow(authz.Manage); err != nil {
		return ProfileRetirement{}, err
	}
	return a.retirement(ctx, "ca_profile", id, nil, nil)
}

func (a Acting) retireProfile(ctx context.Context, typ, id, confirmName string, removedRecords []TXTRecord) error {
	s := a.s
	_, err := a.retirement(ctx, typ, id, removedRecords, func(tx *sql.Tx, found ProfileRetirement, detail map[string]any) error {
		if confirmName != found.Name {
			return conflictf("type the current profile name exactly as shown")
		}
		if found.Need != "" {
			return conflictf("%s", found.Reason)
		}
		detail["name"] = found.Name
		if found.Issuing != nil {
			if err := a.retireIssuingCA(ctx, tx, id, found.Issuing, detail); err != nil {
				return err
			}
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: typ + ".retired", ObjectType: typ, ObjectID: id, Detail: detail})
		}
		conditions, err := store.OpenAlertConditions(ctx, tx, typ, id)
		if err != nil {
			return err
		}
		for _, condition := range conditions {
			if err := s.Audit.CloseAlertWithReason(ctx, tx, typ, id, condition, "profile retired"); err != nil {
				return err
			}
		}
		if len(removedRecords) != 0 {
			detail["removed_records"] = removedRecords
			if err := store.ProfileRecordsRemoved(ctx, tx, id, s.Clock.Now()); err != nil {
				return err
			}
		}
		if typ == "dns_profile" {
			err = store.RetireDNSProfile(ctx, tx, id, keystore.PurposeDNSCredential, s.Clock.Now())
		} else {
			err = store.RetireCAProfile(ctx, tx, id, keystore.PurposeAccountKey, acme.PurposeEABKey, s.Clock.Now())
		}
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: typ + ".retired", ObjectType: typ, ObjectID: id, Detail: detail})
	})
	return err
}

// retirement reads what still needs the profile. The change, if there is one,
// runs in the same transaction. Records that a person confirmed as removed do
// not hold the profile, if they are exactly the ones it cannot remove itself.
func (a Acting) retirement(ctx context.Context, typ, id string, removedRecords []TXTRecord, change func(*sql.Tx, ProfileRetirement, map[string]any) error) (ProfileRetirement, error) {
	var found ProfileRetirement
	if approval.IsMCP(ctx) {
		return found, authz.ErrRole
	}
	s := a.s
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		var retired time.Time
		var need func(context.Context, *sql.Tx) (ProfileRetirement, error)
		detail := map[string]any{}
		if typ == "dns_profile" {
			p, err := store.GetDNSProfile(ctx, tx, id)
			if err != nil {
				return err
			}
			found.Name, retired = p.Name, p.Retired
			detail["environment"], detail["provider"], detail["zones"] = p.Environment, p.Provider, p.Zones
			need = func(ctx context.Context, tx *sql.Tx) (ProfileRetirement, error) { return s.dnsProfileNeed(ctx, tx, p) }
		} else {
			p, err := store.GetCAProfile(ctx, tx, id)
			if err != nil {
				return err
			}
			if p.Source == store.CASourceManual {
				return conflictf("%s stands for certificates that another CA signs by hand. It issues nothing, so it is not retired", p.Name)
			}
			found.Name, retired = p.Name, p.Retired
			detail["environment"], detail["source"] = p.Environment, p.Source
			if p.AccountURL != "" {
				detail["account_url"] = p.AccountURL
			}
			need = func(ctx context.Context, tx *sql.Tx) (ProfileRetirement, error) {
				if p.Source == store.CASourceVernimp {
					return s.issuingCARetirement(ctx, tx, p)
				}
				return s.caProfileNeed(ctx, tx, p)
			}
		}
		if err := refuseRetired(found.Name, retired); err != nil {
			return err
		}
		held, err := need(ctx, tx)
		if err != nil {
			return err
		}
		if len(removedRecords) != 0 {
			if held.Need == "" || held.Need == NeedRecord && !slices.Equal(held.Records, removedRecords) {
				return conflictf("the DNS records of this profile changed. Review them again")
			}
			if held.Need == NeedRecord {
				held = ProfileRetirement{}
			}
		}
		if held.Need == "" && held.Issuing == nil {
			if held, err = s.profileWork(ctx, tx, typ, id); err != nil {
				return err
			}
		}
		held.Name = found.Name
		found = held
		if change == nil {
			return nil
		}
		return change(tx, found, detail)
	})
	return found, err
}

// profileWork reports unfinished work and approvals that name the profile.
func (s *Service) profileWork(ctx context.Context, tx *sql.Tx, typ, id string) (ProfileRetirement, error) {
	out, err := s.profileUnfinished(ctx, tx, typ, id)
	if err != nil || out.Need != "" {
		return out, err
	}
	if err = s.profileApproved(ctx, tx, typ, id); errors.Is(err, ErrConflict) {
		return ProfileRetirement{Need: NeedWork, Reason: strings.TrimPrefix(err.Error(), ErrConflict.Error()+": ")}, nil
	}
	return out, err
}

// profileUnfinished is profileWork without the approvals.
func (s *Service) profileUnfinished(ctx context.Context, tx *sql.Tx, typ, id string) (ProfileRetirement, error) {
	var out ProfileRetirement
	err := s.profileBusy(ctx, tx, typ, id)
	if err == nil || !errors.Is(err, ErrConflict) {
		return out, err
	}
	out.Need, out.Reason = NeedWork, strings.TrimPrefix(err.Error(), ErrConflict.Error()+": ")
	err = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE state IN ('queued','running','needs_attention') AND (subject_id=?1 OR instr(params,?1)>0) ORDER BY created_ms LIMIT 1`, id).Scan(&out.JobID)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return out, err
}

func (s *Service) caProfileNeed(ctx context.Context, tx *sql.Tx, p store.CAProfile) (ProfileRetirement, error) {
	var out ProfileRetirement
	use, err := store.GetProfileUse(ctx, tx, "ca_profile", p.ID)
	if err != nil {
		return out, err
	}
	switch {
	case use.Reissue != "":
		out.Need, out.Reason = NeedReissue, fmt.Sprintf("A reissue between %s and %s has not ended. Let it finish or stop it first.", p.Name, use.Reissue)
	case len(use.Certificates) != 0:
		out.Need, out.Certificates = NeedCertificates, use.Certificates
		out.Reason = fmt.Sprintf("%s from %s: %s. Reissue them from another CA, or remove them from inventory.", countOf(len(use.Certificates), "certificate renews", "certificates renew"), p.Name, someOf(certificateNamesOf(use.Certificates)))
	case len(use.SCEPProfiles) != 0:
		out.Need, out.Reason = NeedEnrollment, fmt.Sprintf("Devices get certificates from %s through the SCEP or EST profile %s. Delete that profile first.", p.Name, someOf(use.SCEPProfiles))
	case len(use.Teams) != 0:
		out.Need, out.Reason = NeedTeam, fmt.Sprintf("%s is assigned to the team %s. Remove the assignment first.", p.Name, someOf(use.Teams))
	}
	if out.Need != "" || p.Source != store.CASourceACME || p.AccountKeySecretID == "" {
		return out, nil
	}
	// Only the account can revoke these, unless its key cannot be used anyway.
	key, err := s.Keys.Get(ctx, tx, p.AccountKeySecretID, p.ID, keystore.PurposeAccountKey)
	if err != nil {
		return out, ctx.Err()
	}
	key.Zero()
	valid, err := store.RevocableACMECertificates(ctx, tx, p.ID, s.Clock.Now())
	if err != nil || len(valid) == 0 {
		return out, err
	}
	out.Need, out.Certificates = NeedRevocation, valid
	out.Reason = fmt.Sprintf("Only the account of %s can revoke %s: %s. Revoke them, or retire the profile after the last one has expired on %s.",
		p.Name, countOf(len(valid), "certificate that is still valid", "certificates that are still valid"), someOf(certificateNamesOf(valid)), valid[0].NotAfter.UTC().Format("2006-01-02 15:04 UTC"))
	return out, nil
}

func (s *Service) dnsProfileNeed(ctx context.Context, tx *sql.Tx, p store.DNSProfile) (ProfileRetirement, error) {
	var out ProfileRetirement
	use, err := store.GetProfileUse(ctx, tx, "dns_profile", p.ID)
	if err != nil {
		return out, err
	}
	switch {
	case len(use.Certificates) != 0:
		out.Need, out.Certificates = NeedCertificates, use.Certificates
		out.Reason = fmt.Sprintf("%s their names through %s: %s. Choose another DNS provider for them, or remove them from inventory.", countOf(len(use.Certificates), "certificate proves", "certificates prove"), p.Name, someOf(certificateNamesOf(use.Certificates)))
	case len(use.SCEPProfiles) != 0:
		out.Need, out.Reason = NeedEnrollment, fmt.Sprintf("The SCEP or EST profile %s uses %s. Change that profile first.", someOf(use.SCEPProfiles), p.Name)
	case len(use.Teams) != 0:
		out.Need, out.Reason = NeedTeam, fmt.Sprintf("%s is assigned to the team %s. Remove the assignment first.", p.Name, someOf(use.Teams))
	}
	if out.Need != "" {
		return out, nil
	}
	if d, err := s.DNS.Lookup(p.Provider); err == nil && d.Challenge != "" {
		return out, nil // answers of this server, not records at a provider
	}
	left, err := store.ProfileLeftRecords(ctx, tx, p.ID)
	if err != nil || len(left) == 0 {
		return out, err
	}
	key, err := s.Keys.Local(ctx, tx, p.CredentialSecretID, p.ID, keystore.PurposeDNSCredential)
	if ctx.Err() != nil {
		return out, ctx.Err()
	} else if err != nil {
		for _, r := range left {
			out.Records = append(out.Records, TXTRecord{r.Name, r.Value})
		}
		slices.SortFunc(out.Records, func(x, y TXTRecord) int { return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Value, y.Value)) })
		out.Records = slices.Compact(out.Records)
		out.Need = NeedRecord
		out.Reason = fmt.Sprintf("The stored credential of %s can't be opened, so VERNIMP can't remove its remaining DNS records. Remove them at the provider yourself, then confirm it here.", p.Name)
		return out, nil
	}
	key.Zero()
	out.Need, out.JobID = NeedRecord, left[0].JobID
	out.Reason = fmt.Sprintf("An order of %s left the DNS record %s, and only %s can remove it. Open its job and remove the record first.", left[0].Certificate, left[0].Name, p.Name)
	return out, nil
}

func certificateNamesOf(all []store.ProfileCertificate) []string {
	names := make([]string, len(all))
	for i, c := range all {
		names[i] = c.Name
	}
	return names
}

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// someOf names up to three of the names.
func someOf(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
}

// refuseRetired stops a change of a profile that was retired.
func refuseRetired(name string, retired time.Time) error {
	if retired.IsZero() {
		return nil
	}
	return conflictf("%v", &store.RetiredError{Name: name, Since: retired})
}

// checkProfilesInUse refuses a retired CA or DNS profile. An unknown one is
// left to the caller, whose message fits better.
func checkProfilesInUse(ctx context.Context, q store.Querier, caID string, dnsIDs []string) error {
	var retired *store.RetiredError
	if caID != "" {
		if _, err := store.CAForWork(ctx, q, caID); errors.As(err, &retired) {
			return conflictf("%v", retired)
		}
	}
	for _, id := range dnsIDs {
		if _, err := store.DNSForWork(ctx, q, id); errors.As(err, &retired) {
			return conflictf("%v", retired)
		}
	}
	return nil
}

// profileNameTaken explains why a new profile was not stored: the profile that
// has the name may be a retired one, which no list to choose from shows.
func profileNameTaken(ctx context.Context, tx *sql.Tx, typ, name string, err error) error {
	if !errors.Is(err, store.ErrConflict) {
		return err
	}
	retired, readErr := store.ProfileNameRetired(ctx, tx, typ == "dns_profile", name)
	switch {
	case readErr != nil:
		return errors.Join(err, readErr)
	case retired:
		return conflictf("a retired profile is called %s and keeps its name for the history. Choose another name", name)
	default:
		return conflictf("a profile called %s already exists. Choose another name", name)
	}
}
