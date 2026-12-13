package e2e_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const m14AuditPath = "/api/v1/reports/audit"

type m14UnreadResponse struct {
	*httptest.ResponseRecorder
	writing  chan struct{}
	release  <-chan struct{}
	deadline time.Time
}

func (r *m14UnreadResponse) SetWriteDeadline(at time.Time) error {
	r.deadline = at
	return nil
}

func (r *m14UnreadResponse) Write(p []byte) (int, error) {
	if r.writing != nil && r.Code == http.StatusOK {
		close(r.writing)
		r.writing = nil
		<-r.release
	}
	return r.ResponseRecorder.Write(p)
}

func m14AuditFixture(w *world) audit.Row {
	w.t.Helper()
	err := w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		detail := map[string]any{"text": strings.Repeat("record ", 20)}
		for range 1100 {
			if err := w.app.Audit.AppendTx(w.ctx, tx, audit.Event{Actor: "system", Action: "test.fixture", Detail: detail}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		w.t.Fatal(err)
	}
	items, _, err := w.app.Audit.Recent(w.ctx, 1)
	if err != nil {
		w.t.Fatal(err)
	}
	return items[0]
}

func m14ReportRequest(ctx context.Context, c *client, path string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, c.w.srv.URL+path, nil)
	for _, cookie := range c.http.Jar.Cookies(req.URL) {
		req.AddCookie(cookie)
	}
	return req
}

func TestM14AuditExportsLeaveConnectionsForCertificateReads(t *testing.T) {
	w := newWorld(t)
	viewer := w.user("viewer")
	m14AuditFixture(w)
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var wg sync.WaitGroup
	defer func() { unblock(); wg.Wait() }()

	handler := w.app.API.Handler()
	for i := 0; i < 2; i++ {
		writing := make(chan struct{})
		out := &m14UnreadResponse{ResponseRecorder: httptest.NewRecorder(), writing: writing, release: release}
		wg.Go(func() { handler.ServeHTTP(out, m14ReportRequest(ctx, viewer, m14AuditPath)) })
		select {
		case <-writing:
		case <-ctx.Done():
			t.Fatal("an admitted export did not start writing")
		}
		if delta := out.deadline.Sub(w.clk.Now()); delta <= time.Minute || delta > 10*time.Minute {
			t.Errorf("stream deadline extension = %s, want more than one minute and at most ten", delta)
		}
	}
	if inUse := w.app.DB.SQL().Stats().InUse; inUse != 0 {
		t.Errorf("slow export responses still hold %d database connections", inUse)
	}
	// The first two clients have stopped reading with rows still to export.
	// Keep both active while two more viewers try the same endpoint.
	checked := make(chan struct{}, 2)
	for range 2 {
		wg.Go(func() {
			defer func() { checked <- struct{}{} }()
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, m14ReportRequest(ctx, viewer, m14AuditPath))
			if out.Code != http.StatusTooManyRequests || !strings.Contains(out.Body.String(), "audit exports") {
				t.Errorf("extra audit export got status %d, want 429 with an explanation", out.Code)
			}
		})
	}
	req := m14ReportRequest(ctx, viewer, "/api/v1/certificates")
	req.RequestURI = ""
	res, err := viewer.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("certificate list with four export requests returned %d", res.StatusCode)
	}
	for range 2 {
		select {
		case <-checked:
		case <-ctx.Done():
			t.Fatal("additional audit requests did not get a response")
		}
	}
	unblock()
	wg.Wait()
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, m14ReportRequest(ctx, viewer, m14AuditPath))
	if out.Code != http.StatusOK {
		t.Errorf("completed audit downloads did not release their slots: %d", out.Code)
	}
}

func TestM14AuditExportSequenceCeiling(t *testing.T) {
	w := newWorld(t)
	viewer := w.user("viewer")
	head := m14AuditFixture(w)
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	release, writing, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	out := &m14UnreadResponse{ResponseRecorder: httptest.NewRecorder(), writing: writing, release: release}
	go func() {
		defer close(done)
		w.app.API.Handler().ServeHTTP(out, m14ReportRequest(ctx, viewer, m14AuditPath))
	}()
	select {
	case <-writing:
	case <-ctx.Done():
		close(release)
		<-done
		t.Fatal("audit response did not start writing")
	}
	err := w.app.Audit.Append(ctx, audit.Event{Actor: "system", Action: "test.after.export.started"})
	close(release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if h := out.Result().Header; h.Get("X-Vernimp-Audit-Head-Seq") != strconv.FormatInt(head.Seq, 10) ||
		h.Get("X-Vernimp-Audit-Head-Hash") != head.Hash || h.Get("X-Vernimp-Audit-From") == "" || h.Get("X-Vernimp-Audit-To") == "" {
		t.Error("audit response did not identify its range and original head")
	}
	dec := json.NewDecoder(bytes.NewReader(out.Body.Bytes()))
	var count int
	var last int64
	for dec.More() {
		var row struct{ Seq int64 }
		if err := dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.Seq > head.Seq || row.Seq <= last {
			t.Fatalf("audit page contains sequence %d after %d with ceiling %d", row.Seq, last, head.Seq)
		}
		count++
		last = row.Seq
	}
	if count < 1100 || last != head.Seq {
		t.Errorf("export returned %d rows through %d, want the fixture through %d", count, last, head.Seq)
	}
}
