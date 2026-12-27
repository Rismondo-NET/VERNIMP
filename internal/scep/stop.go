package scep

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A certificate that AD CS issued and the profile does not allow comes from a
// wrong template, and the template is the same for every device. So the whole
// profile sends nothing more to the CA until an administrator says that the
// template was corrected. Otherwise each device that renews by itself would
// make the CA issue another unusable certificate.

const (
	causeStopped  = "adcs_stopped"
	stopCondition = "scep_certificate_withheld"
)

// withheldNow is the time of the first such certificate whose request is not
// settled yet, for the profile p. It stops the profile at once.
const withheldNow = `(SELECT min(a.checked_ms) FROM scep_requests q JOIN adcs_requests a ON a.job_id=q.job_id WHERE q.profile_id=p.id AND ` + unsettled + `)`

const unsettled = `q.state='issuing' AND a.state='failed' AND a.disposition IN ('` + causes.ADCSInvalidCertificate + `','` + causes.ADCSIssuedOutOfBand + `')`

// Stop says why a profile sends nothing to the CA.
type Stop struct {
	At time.Time `json:"at"`
	// Certificates are all that the CA issued and no device got, the newest first.
	Certificates []Withheld `json:"certificates"`
}

type Withheld struct {
	ADCSRequestID int32    `json:"adcsRequestId,omitempty"`
	Names         []string `json:"names"`
	CertificateID string   `json:"certificateId"`
}

func (s *Server) withheld(ctx context.Context, p *Profile) error {
	if p.stopped == 0 {
		return nil
	}
	p.Stopped = &Stop{At: store.T(p.stopped), Certificates: []Withheld{}}
	rows, err := s.db().QueryContext(ctx, `SELECT COALESCE(a.request_id,0),q.identity,COALESCE(q.certificate_id,'') FROM scep_requests q LEFT JOIN adcs_requests a ON a.job_id=q.job_id
		WHERE q.profile_id=? AND ((q.cause=? OR q.cause LIKE ?) AND q.updated_ms>=? OR (`+unsettled+`)) ORDER BY q.updated_ms DESC,q.rowid DESC`, p.ID, OrderUnusable, withheldDevice+"%", p.stopped)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var w Withheld
		var raw string
		var who identity
		if err := rows.Scan(&w.ADCSRequestID, &raw, &w.CertificateID); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &who); err != nil {
			return err
		}
		w.Names = slices.DeleteFunc(who.names(), func(n string) bool { return n == "" })
		p.Stopped.Certificates = append(p.Stopped.Certificates, w)
	}
	return rows.Err()
}

// stop records the first withheld certificate of a profile and opens one alert.
// now is the time stored on the request, because withheld compares the two.
func (s *Server) stop(ctx context.Context, tx *sql.Tx, p Profile, row record, now int64) error {
	result, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET stopped_ms=? WHERE id=? AND stopped_ms IS NULL", now, p.ID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	var id int32
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT request_id FROM adcs_requests WHERE job_id=?),0)", row.job).Scan(&id); err != nil {
		return err
	}
	if err := s.event(ctx, tx, "system", p.Protocol+".profile_stopped", p.ID, map[string]any{"request": row.id, "adcs_request_id": id, "certificate": row.certificate}); err != nil {
		return err
	}
	which := "the certificate"
	if id != 0 {
		which = fmt.Sprintf("CA request %d", id)
	}
	text := fmt.Sprintf(
		"%s sends no more requests to AD CS, because the CA issued a certificate that the profile does not allow. Revoke %s, correct the template or the profile, and let the profile go on.", p.Label(), which)
	if p.Issuer == issuerVernimp {
		text = p.Label() + " issues no more certificates, because its CA signed one that the profile does not allow. Revoke the certificate, correct the CA or the profile, and let the profile go on."
	}
	if lateReason(strings.TrimPrefix(row.cause, withheldDevice)) != "" {
		text = p.Label() + " issues no more certificates. It no longer allowed a signed certificate before its device got it, and withheld it. Revoke the certificate and let the profile go on."
	}
	return s.ca.Audit.RaiseAlert(ctx, tx, "scep_profile", p.ID, stopCondition, text)
}

// goOn ends the stop.
func (s *Server) goOn(ctx context.Context, tx *sql.Tx, actor string, p Profile, how string) error {
	if p.stopped == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET stopped_ms=NULL WHERE id=?", p.ID); err != nil {
		return err
	}
	if err := s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", p.ID, stopCondition); err != nil {
		return err
	}
	return s.event(ctx, tx, actor, p.Protocol+".profile_resumed", p.ID, map[string]any{"decision": how})
}

// Resume lets a stopped profile send requests again after an administrator
// corrected the template.
func (s *Server) Resume(ctx context.Context, actor, id string) error {
	if err := s.settle(ctx, id); err != nil {
		return err
	}
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		return s.goOn(ctx, tx, actor, p, "template_corrected")
	})
}

// notSentText is the message of a request that was not sent. The job knows why.
func notSentText(code string) string {
	const again = " If the device asks again, VERNIMP tries again after an hour at the earliest, and after each further failure later, up to a day."
	switch code {
	case causes.ADCSDeviceOrder:
		return "The request was not sent to the CA, because the profile no longer allowed it, was stopped or turned off, or an earlier certificate of the device was revoked. The device has to ask again once the profile allows it."
	case "":
		return "The request did not reach the CA. Open the certificate for the reason." + again
	}
	return "The request did not reach the CA. " + strings.TrimSuffix(causes.Sentence(causes.Cause{Code: code}, false), ".") + "." + again
}
