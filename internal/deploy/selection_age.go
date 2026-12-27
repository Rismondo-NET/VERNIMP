package deploy

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Compare the full identity, never the truncated names used for display.
func sameLeafNames(a, b *x509.Certificate) bool {
	names := func(c *x509.Certificate) []string {
		out := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
		for _, n := range c.DNSNames {
			out = append(out, "dns:"+strings.ToLower(strings.TrimSuffix(n, ".")))
		}
		for _, ip := range c.IPAddresses {
			out = append(out, "ip:"+ip.String())
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	left := names(a)
	return len(left) > 0 && slices.Equal(left, names(b))
}

// A refusal before a selector write is never a reason to compensate an
// earlier write. Keep the existing per-system delivery alert and retry path.
type selectionHeld struct{ *engine.Parked }

func (h *selectionHeld) Unwrap() error { return h.Parked }

func knownLeaf(ctx context.Context, q store.Querier, fp string) (bool, error) {
	var known bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions WHERE fingerprint=?)`, fp).Scan(&known)
	return known, err
}

const lastRestore = `SELECT COALESCE(max(seq),0) FROM audit_log WHERE action='backup.restored'`

// fromArchive says whether an archive restored here brought this delivery, or
// the server started it by itself for a version from before that restore. The
// log is never shortened, so the usual answer has to come from an index.
func (d *Deployer) fromArchive(ctx context.Context, q store.Querier, s subject) (bool, error) {
	var restored int64
	if err := q.QueryRowContext(ctx, lastRestore).Scan(&restored); err != nil {
		return false, err
	}
	if d.ClaimDevice != nil { // only a tenant's own database has recovery points
		var point int64
		if err := q.QueryRowContext(ctx, `SELECT COALESCE(max(seq),0) FROM audit_log WHERE action='tenant.restored' AND object_type='tenant' AND actor='system'`).Scan(&point); err != nil {
			return false, err
		}
		restored = max(restored, point)
	}
	if restored == 0 {
		return false, nil
	}
	// A place set apart from a delivery still belongs to the person who started it.
	var archived bool
	err := q.QueryRowContext(ctx, `SELECT NOT EXISTS (
			SELECT 1 FROM audit_log WHERE seq>?1 AND object_type='certificate' AND object_id=?2
			AND action IN ('version.issued','version.imported','version.manual_uploaded') AND json_extract(detail,'$.version')=?3)
		AND NOT EXISTS (
			SELECT 1 FROM audit_log WHERE seq>?1 AND object_type='job' AND action='job.submitted' AND actor<>'system'
			AND object_id IN (?4,(SELECT job_id FROM deployments WHERE id=?5 AND ?5<>'')))`,
		restored, s.ver.CertificateID, s.ver.ID, s.dep.JobID, s.dep.SeparatedFrom).Scan(&archived)
	return archived, err
}

func (d *Deployer) protectSelection(ctx context.Context, s subject, p store.DeploymentBinding, st adapters.State, want *x509.Certificate) error {
	// Only the archive can have lost a later issuance. Use insertion order
	// even if the server clock changed. A new operator submission authorizes
	// this exact delivery. Resuming a system or retrying old work does not.
	q := d.DB.SQL()
	fromArchive, err := d.fromArchive(ctx, q, s)
	if err != nil {
		return remote.New(remote.Retryable, "check the restored delivery", err)
	}
	if !fromArchive {
		return nil
	}
	hold := func(fp string, end time.Time) error {
		if known, err := knownLeaf(ctx, q, fp); err != nil {
			return remote.New(remote.Retryable, "check the selected certificate", err)
		} else if known {
			return nil
		}
		date := "unknown"
		if !end.IsZero() {
			date = end.UTC().Format(time.RFC3339)
		}
		msg := fmt.Sprintf("Delivery stopped after restore. Compare the system certificate %s (expiry %s) with the proposed certificate %s (expiry %s). Keep the current certificate, renew now or start a new delivery of the version you chose.", short(fp), date, short(s.ver.Fingerprint), s.ver.NotAfter.UTC().Format(time.RFC3339))
		return &selectionHeld{&engine.Parked{Reason: msg, Evidence: map[string]any{"binding": p.BindingID, "currentFingerprint": fp, "proposedFingerprint": s.ver.Fingerprint, "currentExpiry": date, "proposedExpiry": s.ver.NotAfter}}}
	}
	// Configuration can differ from what the service presents. Check all
	// configured endpoints through the same address policy as verification.
	fp := st.Fingerprints[p.Key]
	if fp == "" && !st.EmptySelections[p.Key] {
		fp = p.ReplacesFingerprint
		if fp == "" && p.LossyBaseline != nil {
			fp = *p.LossyBaseline
		}
	}
	observed := st.Leaves[p.Key]
	kind, _ := s.adapter.Manifest().KindAt(p.Kind, p.Params)
	for _, ep := range p.Endpoints {
		res := d.probe(ctx, s, ep, s.ver.Fingerprint, kind, p.Params)
		if res.Leaf == nil {
			continue
		}
		if res.ServedLeafFingerprint == fp {
			observed = res.Leaf
		}
		if !res.FingerprintMatch && !res.ServedNotAfter.Before(s.ver.NotAfter) && sameLeafNames(want, res.Leaf) {
			if err := hold(res.ServedLeafFingerprint, res.ServedNotAfter); err != nil {
				return err
			}
		}
	}
	if fp == "" || fp == s.ver.Fingerprint {
		return nil
	}
	// ReplacesNotAfter belongs only to the selection frozen in the plan.
	// Atomic plans may keep the original fingerprint in LossyBaseline.
	end := p.ReplacesNotAfter
	if observed != nil {
		if !sameLeafNames(want, observed) {
			return nil
		}
		end = observed.NotAfter
	} else if p.ReplacesFingerprint != "" && fp != p.ReplacesFingerprint {
		return hold(fp, time.Time{})
	}
	if end.IsZero() || !end.Before(s.ver.NotAfter) {
		return hold(fp, end)
	}
	return nil
}
