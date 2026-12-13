package acme

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckCAA is the shared evaluation behind order placement and the DNS plan.
func (s *Issuer) CheckCAA(ctx context.Context, names []string, ca store.CAProfile) []dnscheck.CAAResult {
	row := s.CACatalogue().CAAEntry(ca.CatalogueID, ca.DirectoryURL, ca.ID != "")
	return s.Resolver.CheckCAA(ctx, names, row.CAAIssuers, row.CAAExempt)
}

// CAAObservation is the last DNS evidence displayed for a saved certificate.
type CAAObservation struct {
	CAA          []dnscheck.CAAResult `json:"caa"`
	CAACheckedAt *time.Time           `json:"caaCheckedAt"`
}

func (s *Issuer) CachedCAA(ctx context.Context, id string) (CAAObservation, error) {
	out := CAAObservation{CAA: []dnscheck.CAAResult{}}
	var checked int64
	var results string
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT checked_ms,results FROM certificate_caa_evidence WHERE certificate_id=?`, id).
		Scan(&checked, &results)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	at := store.T(checked)
	out.CAACheckedAt = &at
	err = json.Unmarshal([]byte(results), &out.CAA)
	return out, err
}

// RefreshCAA always queries DNS. The returned results are this invocation's
// evidence even if a newer concurrent lookup has already filled the cache.
func (s *Issuer) RefreshCAA(ctx context.Context, cert store.Certificate, ca store.CAProfile) (CAAObservation, error) {
	at := s.Clock.Now().UTC().Truncate(time.Millisecond)
	out := CAAObservation{CAA: s.CheckCAA(ctx, cert.Names, ca), CAACheckedAt: &at}
	_, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO certificate_caa_evidence(certificate_id,checked_ms,results) VALUES(?,?,?)
		ON CONFLICT(certificate_id) DO UPDATE SET checked_ms=excluded.checked_ms,results=excluded.results
		WHERE excluded.checked_ms>=certificate_caa_evidence.checked_ms`, cert.ID, store.Ms(at), store.JSONString(out.CAA))
	return out, err
}

func (s *Issuer) preflightCAA(ctx context.Context, job engine.Job, sub subject, recordWarnings bool) error {
	observed, err := s.RefreshCAA(ctx, sub.cert, sub.ca)
	if err != nil {
		return err
	}
	var warnings []string
	for _, result := range observed.CAA {
		switch result.Status {
		case dnscheck.CAAForbidden:
			return &engine.Parked{
				Reason:   fmt.Sprintf("CAA forbids issuance for %s (%s). %s", result.Name, result.Record, result.Message),
				Code:     cause.CAAForbidden,
				Evidence: map[string]any{"name": result.Name, "record": result.Record, "detail": result.Message},
			}
		case dnscheck.CAAUnchecked:
			warnings = append(warnings, result.Name+" — "+result.Message)
		}
	}
	if recordWarnings && len(warnings) > 0 {
		return s.Audit.Append(ctx, audit.Event{Actor: "system", Action: "acme.caa.unchecked", ObjectType: "certificate", ObjectID: sub.cert.ID,
			Detail: map[string]any{"job": job.ID, "warnings": warnings}})
	}
	return nil
}
