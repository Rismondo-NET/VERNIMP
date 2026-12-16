package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type reportBody struct {
	contentType string
	write       func(io.Writer) error
	logFailure  func()
}

func (b reportBody) send(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", b.contentType)
	w.WriteHeader(status)
	if err := b.write(w); err != nil {
		b.logFailure()
		// Abort the HTTP stream so clients cannot mistake a truncated
		// CSV or JSONL transfer for a complete download.
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) download(c *call, filename, contentType string, write func(io.Writer) error) (int, any, error) {
	c.w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	return http.StatusOK, reportBody{contentType, write, func() {
		s.Log.Error("report download ended before completion", "file", filename)
	}}, nil
}

var errReport = errors.New("the report could not be exported")

func (s *Server) inventory(c *call, now time.Time) ([]reports.Certificate, error) {
	return reports.Inventory(c.r.Context(), s.db(), now, s.reportRenewal, s.Service.Adapters)
}

func (s *Server) reportRenewal(ctx context.Context, cert store.Certificate, version store.Version, at time.Time) (time.Time, string, error) {
	plan, err := s.Service.RenewalPlanForReport(ctx, cert, version, at)
	return plan.OrderAt(), plan.Source, err
}

func reportExport(c *call, name, format string, bounds *reports.Range) audit.Event {
	detail := map[string]any{"format": format}
	if bounds != nil {
		detail["from"], detail["to"] = bounds.From.Format(time.RFC3339Nano), bounds.To.Format(time.RFC3339Nano)
	}
	return audit.Event{Actor: c.user.ID, Action: "report.export.requested", ObjectType: "report", ObjectID: name, Detail: detail}
}

func (s *Server) reportCertificates(c *call) (int, any, error) {
	query := c.r.URL.Query()
	format := query.Get("format")
	switch query.Get("view") {
	case "history":
		return s.reportHistory(c, format)
	case "compliance":
		return s.reportCompliance(c, format)
	case "", "inventory":
	default:
		return failed(fmt.Errorf("%w: view must be inventory, compliance or history", errBadRequest))
	}
	if format == "" {
		format = "json"
	}
	if format != "csv" && format != "json" {
		return failed(fmt.Errorf("%w: format must be csv or json", errBadRequest))
	}
	certs, err := s.inventory(c, s.Service.Clock.Now())
	if err != nil || s.Audit.Append(c.r.Context(), reportExport(c, "certificates", format, nil)) != nil {
		return failed(errReport)
	}
	if format == "csv" {
		return s.download(c, "vernimp-certificates.csv", "text/csv; charset=utf-8", func(w io.Writer) error {
			return reports.WriteInventoryCSV(w, certs)
		})
	}
	c.w.Header().Set("Content-Disposition", "attachment; filename=\"vernimp-certificates.json\"")
	return ok(map[string]any{"certificates": certs})
}

func (s *Server) reportExpiry(c *call) (int, any, error) {
	now := s.Service.Clock.Now().UTC()
	certs, err := s.inventory(c, now)
	if err != nil || s.Audit.Append(c.r.Context(), reportExport(c, "expiry", "ics", nil)) != nil {
		return failed(errReport)
	}
	return s.download(c, "vernimp-expiry.ics", "text/calendar; charset=utf-8", func(w io.Writer) error {
		return reports.WriteCalendar(w, certs, now)
	})
}

const (
	auditExportSlots = 2
	auditWriteWindow = 2 * time.Minute
	auditExportLimit = 10 * time.Minute
)

func (s *Server) reportAudit(c *call) (int, any, error) {
	query := c.r.URL.Query()
	format := query.Get("format")
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		return failed(fmt.Errorf("%w: format must be jsonl or csv", errBadRequest))
	}
	now := s.Service.Clock.Now()
	bounds, err := reports.AuditRange(query.Get("from"), query.Get("to"), now)
	if err != nil {
		return failed(fmt.Errorf("%w: %s", errBadRequest, err))
	}
	if s.auditExports.Add(1) > auditExportSlots {
		s.auditExports.Add(-1)
		return http.StatusTooManyRequests, map[string]string{"error": "Two audit exports are already running. Wait for one to finish, then try again."}, nil
	}
	ctx, cancel := clock.WithTimeout(c.r.Context(), auditExportLimit)
	release := func() {
		cancel()
		s.auditExports.Add(-1)
	}
	streaming := false
	defer func() {
		if !streaming {
			release()
		}
	}()
	deadline := s.auditExportDeadline(c.w, now.Add(auditExportLimit))
	if err := deadline(); err != nil {
		return failed(errReport)
	}
	head := audit.Head{Hash: audit.GenesisHash}
	if err := s.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1").
			Scan(&head.Seq, &head.Hash); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, reportExport(c, "audit", format, &bounds))
	}); err != nil {
		return failed(errReport)
	}
	export, err := reports.OpenAudit(ctx, s.db(), bounds, head.Seq)
	if err != nil {
		return failed(errReport)
	}
	contentType := "application/x-ndjson; charset=utf-8"
	if format == "csv" {
		contentType = "text/csv; charset=utf-8"
	}
	header := c.w.Header()
	header.Set("X-Vernimp-Audit-From", bounds.From.Format(time.RFC3339Nano))
	header.Set("X-Vernimp-Audit-To", bounds.To.Format(time.RFC3339Nano))
	header.Set("X-Vernimp-Audit-Head-Seq", strconv.FormatInt(head.Seq, 10))
	header.Set("X-Vernimp-Audit-Head-Hash", head.Hash)
	streaming = true
	return s.download(c, "vernimp-audit."+format, contentType, func(w io.Writer) error {
		defer release()
		return export.Write(ctx, w, format, deadline)
	})
}

func (s *Server) auditExportDeadline(w http.ResponseWriter, stop time.Time) func() error {
	controller := http.NewResponseController(w)
	return func() error {
		now := s.Service.Clock.Now()
		if !now.Before(stop) {
			return context.DeadlineExceeded
		}
		until := now.Add(auditWriteWindow)
		if until.After(stop) {
			until = stop
		}
		err := controller.SetWriteDeadline(until)
		if errors.Is(err, http.ErrNotSupported) {
			// In-process response recorders have no socket to time out.
			return nil
		}
		return err
	}
}
