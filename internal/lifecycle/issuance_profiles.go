package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func profileZones(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, invalid("at least one zone is required")
	}
	zones := make([]string, 0, len(input))
	seen := map[string]bool{}
	for i, raw := range input {
		z := strings.TrimSuffix(strings.TrimSpace(raw), ".")
		_, ipErr := netip.ParseAddr(z)
		if !validHostName(z) || !strings.Contains(z, ".") || strings.HasSuffix(z, ".") || ipErr == nil {
			return nil, invalid("zone %d is not a domain name. Enter a name such as example.org without a wildcard", i+1)
		}
		z = strings.ToLower(z)
		if seen[z] {
			return nil, invalid("zone %d appears twice. Enter each zone once", i+1)
		}
		seen[z] = true
		zones = append(zones, z)
	}
	return zones, nil
}

// These checks and the mutation share one immediate transaction. In particular,
// an ON DELETE CASCADE must never silently remove a team's access restriction.
func (s *Service) unusedProfile(ctx context.Context, tx *sql.Tx, typ, id string) error {
	if err := s.profileBusy(ctx, tx, typ, id); err != nil {
		return err
	}
	var checks []profileCheck
	if typ == "dns_profile" {
		checks = []profileCheck{
			{`SELECT 1 FROM certificates c,json_each(c.dns_profile_ids) d WHERE d.value=? AND c.archived=0`, "a certificate still uses this DNS profile. Keep it for renewal and create a separate profile for other zones"},
			{`SELECT 1 FROM team_dns_profiles WHERE dns_profile_id=?`, "review this DNS profile in Settings → Teams and remove its assignment first"},
			{`SELECT 1 FROM scep_profiles p,json_each(p.policy,'$.dnsProfileIds') d WHERE d.value=?`, "a SCEP or EST profile uses this DNS profile. Change it in Settings → SCEP and EST first"},
			{`SELECT 1 FROM certificates c,json_each(c.dns_profile_ids) d WHERE d.value=?1 UNION ALL SELECT 1 FROM dns_records WHERE dns_profile_id=?1`,
				"the history of past certificates needs this DNS profile as it is. Create a separate profile for other zones. To stop using this one, choose Retire profile…"},
		}
	} else {
		checks = []profileCheck{
			{`SELECT 1 FROM certificates WHERE ca_profile_id=? AND archived=0`, "a certificate still uses this CA. Move it to another CA or remove it from inventory, then choose Retire profile…"},
			{`SELECT 1 FROM team_ca_profiles WHERE ca_profile_id=?`, "review this CA in Settings → Teams and remove its assignment first"},
			{`SELECT 1 FROM scep_profiles WHERE ca_id=?`, "a SCEP or EST profile issues from this CA. Delete it in Settings → SCEP and EST first"},
			{`SELECT 1 FROM certificates WHERE ca_profile_id=?`, "the history of past certificates needs this CA. Choose Retire profile… instead"},
			{`SELECT 1 FROM certificate_templates WHERE ca_profile_id=?`, "this CA has certificate templates. Remove the unused ones first, or choose Retire profile… instead"},
			{`SELECT 1 FROM acme_orders WHERE ca_profile_id=?1 UNION ALL SELECT 1 FROM adcs_requests WHERE ca_profile_id=?1`, "the history of past orders needs this CA. Choose Retire profile… instead"},
			{`SELECT 1 FROM versions WHERE ca_profile_id=?1 UNION ALL SELECT 1 FROM ca_reissues WHERE ca_profile_id=?1 OR target_ca_profile_id=?1
				UNION ALL SELECT 1 FROM ca_reissue_items WHERE ca_profile_id=?1`, "certificates were reissued from or to this CA, and their history needs it. Choose Retire profile… instead"},
			{`SELECT 1 FROM secrets WHERE object_id=? AND purpose='acme-account-key'`, "this CA has an account key. Choose Retire profile… instead"},
		}
	}
	if err := checkProfile(ctx, tx, id, checks); err != nil {
		return err
	}
	return s.profileApproved(ctx, tx, typ, id)
}

type profileCheck struct{ query, reason string }

func checkProfile(ctx context.Context, tx *sql.Tx, id string, checks []profileCheck) error {
	for _, c := range checks {
		var found bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS("+c.query+")", id).Scan(&found); err != nil {
			return err
		}
		if found {
			return conflictf("%s", c.reason)
		}
	}
	return nil
}

// profileBusy refuses while work with the profile is not finished.
func (s *Service) profileBusy(ctx context.Context, tx *sql.Tx, typ, id string) error {
	if err := s.checkRestoreIn(ctx, tx); err != nil {
		return err
	}
	if typ == "dns_profile" {
		pending, unfinished, err := store.DNSProfileTestHold(ctx, tx, id)
		if err != nil {
			return err
		}
		if unfinished {
			return conflictf("a DNS test has no recorded result. Wait for cleanup and check History before changing this profile")
		}
		if pending != nil {
			return conflictf("a DNS test needs a cleanup check. Open Settings → DNS providers → Review cleanup and check all listed TXT values")
		}
	} else {
		if found, err := store.ACMERevocationUnderWay(ctx, tx, id, s.Clock.Now().Add(-2*acmeRevocationLimit)); err != nil {
			return err
		} else if found {
			return conflictf("a revocation with the account of this CA is under way. Try again in a few minutes")
		}
		for _, grant := range s.RequestPolicy.Preauthorized {
			if grant.CAProfileID == id {
				return conflictf("a server request rule names this CA. Review the rule before removing the profile")
			}
		}
	}
	return checkProfile(ctx, tx, id, []profileCheck{
		{`SELECT 1 FROM jobs WHERE state IN ('queued','running','needs_attention') AND (subject_id=?1 OR instr(params,?1)>0)`, "review the unfinished job for this profile in Activity"},
		{`SELECT 1 FROM certificate_requests WHERE state IN ('submitted','approved','running') AND
			(json_extract(input,'$.caProfileId')=?1 OR EXISTS(SELECT 1 FROM json_each(input,'$.dnsProfileIds') WHERE value=?1))`, "finish or decline the pending certificate request first"},
	})
}

func (s *Service) profileApproved(ctx context.Context, tx *sql.Tx, typ, id string) error {
	held, err := store.ProfileApprovals(ctx, tx, typ, id, s.Clock.Now())
	if err != nil {
		return err
	}
	if len(held) != 0 {
		return conflictf("review active approvals first. Revoke the approval that names this profile or wait for it to expire")
	}
	return nil
}

// AcknowledgeDNSTestCleanup records a human check of one finished test. It
// neither contacts the provider nor authorizes a DNS write.
func (a Acting) AcknowledgeDNSTestCleanup(ctx context.Context, id string, checked store.DNSTestCleanup, confirmedAbsent bool) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	if !confirmedAbsent || checked.Record == "" || checked.Value == "" {
		return invalid("check the indicated TXT record at the provider and confirm all listed test values are absent")
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if _, err := store.GetDNSProfile(ctx, tx, id); err != nil {
			return err
		}
		pending, _, err := store.DNSProfileTestHold(ctx, tx, id)
		if err != nil {
			return err
		}
		if pending == nil || *pending != checked {
			return conflictf("the record, test value or marker does not match the pending check. Refresh DNS providers and check all listed values")
		}
		detail := map[string]any{"record": pending.Record, "value": pending.Value}
		if pending.Marker != "" {
			detail["marker"] = pending.Marker
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "dns_profile.test.cleanup_acknowledged", ObjectType: "dns_profile", ObjectID: id,
			Detail: detail})
	})
}

// SetDNSZones changes only an unused profile. No DNS call, test or approval
// is implied. Check the existing credential locally against the new scope.
func (a Acting) SetDNSZones(ctx context.Context, id string, expected, requested []string) error {
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	zones, err := profileZones(requested)
	if err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		p, err := store.GetDNSProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := refuseRetired(p.Name, p.Retired); err != nil {
			return err
		}
		if !slices.Equal(p.Zones, expected) {
			return conflictf("the zones changed. Refresh DNS providers and review the current list")
		}
		if err := s.unusedProfile(ctx, tx, "dns_profile", id); err != nil {
			return err
		}
		def, err := s.DNS.Lookup(p.Provider)
		if err != nil {
			return conflictf("this provider is unavailable. Restore the provider before editing its zones")
		}
		if err := s.Environments.CheckDNS(p.Environment, def.LabOnly, zones); err != nil {
			return fmt.Errorf("%w. Create a separate profile for that environment", err)
		}
		// What is typed decides whether the credential serves the zones. A secret
		// store is not asked.
		credential, err := s.Keys.Local(ctx, tx, p.CredentialSecretID, id, keystore.PurposeDNSCredential)
		if err != nil {
			return err
		}
		defer credential.Zero()
		before := p.Zones
		p.Zones = zones
		if err := s.checkDNSCredential(ctx, tx, p, credential); err != nil {
			return invalid("the stored credential or DNS agent cannot serve these zones. Check the provider settings or create a separate profile")
		}
		if err := store.SetDNSZones(ctx, tx, id, zones); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "dns_profile.zones_changed", ObjectType: "dns_profile", ObjectID: id,
			Detail: map[string]any{"previousZones": before, "zones": zones, "environment": p.Environment}})
	})
}

func (a Acting) DeleteDNSProfile(ctx context.Context, id, confirmName string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.deleteProfile(ctx, "dns_profile", id, confirmName)
}

func (a Acting) DeleteCAProfile(ctx context.Context, id, confirmName string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.deleteProfile(ctx, "ca_profile", id, confirmName)
}

func (a Acting) deleteProfile(ctx context.Context, typ, id, confirmName string) error {
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		var name, environment string
		if typ == "dns_profile" {
			p, err := store.GetDNSProfile(ctx, tx, id)
			if err != nil {
				return err
			}
			name, environment = p.Name, p.Environment
		} else {
			p, err := store.GetCAProfile(ctx, tx, id)
			if err != nil {
				return err
			}
			if p.Source != store.CASourceACME && p.Source != store.CASourceADCS {
				return conflictf("keep this CA for signing and history. Manage VERNIMP CAs on the CA details page")
			}
			if p.AccountURL != "" || p.AccountKeySecretID != "" || p.AbandonedOrders != 0 {
				return conflictf("this profile has an ACME account or order history. Choose Retire profile… instead")
			}
			name, environment = p.Name, p.Environment
		}
		if name == "" || confirmName != name {
			return conflictf("type the current profile name exactly as shown")
		}
		if err := s.unusedProfile(ctx, tx, typ, id); err != nil {
			return err
		}
		if _, err := s.Audit.CloseRemovedObject(ctx, tx, typ, id, name); err != nil {
			return err
		}
		var err error
		if typ == "dns_profile" {
			err = store.DeleteUnusedDNSProfile(ctx, tx, id, keystore.PurposeDNSCredential)
		} else {
			err = store.DeleteUnusedCAProfile(ctx, tx, id, acme.PurposeEABKey)
		}
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: typ + ".deleted", ObjectType: typ, ObjectID: id,
			Detail: map[string]any{"name": name, "environment": environment}})
	})
}

// Planning can wait for DNS outside a transaction. A concurrent admin may
// have changed or removed an unused profile before the certificate is saved.
func checkPlannedZones(ctx context.Context, tx *sql.Tx, original map[string][]string) error {
	for id, zones := range original {
		p, err := store.GetDNSProfile(ctx, tx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && (!p.Retired.IsZero() || !slices.Equal(p.Zones, zones))) {
			return conflictf("a DNS profile changed during planning. Review the zones and check the DNS plan again")
		}
		if err != nil {
			return err
		}
	}
	return nil
}
