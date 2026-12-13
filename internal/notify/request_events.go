package notify

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

func (s *Service) observeCertificateRequest(ctx context.Context, tx *sql.Tx, a audit.Event, at time.Time) error {
	event := RequestUpdated
	subject := "A certificate request was updated"
	if a.Action == "request.submitted" {
		event, subject = RequestSubmitted, "A certificate request is ready for review"
	}
	m := Message{Version: 1, Event: event, EventID: a.ObjectID + ":" + a.Action, OccurredAt: at,
		Subject: subject, Object: &Object{Type: "request", ID: a.ObjectID, Name: "Certificate request"},
		NextAction: "Open Requests in the console to see the status.", URL: s.publicURL + "/#requests"}
	if certificate := stringField(a.Detail, "certificateId"); certificate != "" {
		m.CertificateIDs = []string{certificate}
	}
	return s.route(ctx, tx, m, nil)
}
