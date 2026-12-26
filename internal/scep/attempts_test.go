package scep

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestDeviceAttemptsKeyProofIsRecentAndSpecific(t *testing.T) {
	var a Attempts
	at := time.Unix(1_800_000_000, 0)
	const peer = "192.0.2.1:1234"
	a.KeyFailure(at, peer, "first")
	if !a.FailedKeyProof("first", at.Add(time.Hour)) || a.FailedKeyProof("first", at.Add(-time.Hour)) || a.FailedKeyProof("first", at.Add(25*time.Hour)) {
		t.Fatal("proof outside its time window")
	}
	a.KeyFailure(at.Add(time.Hour), peer, "second")
	if a.FailedKeyProof("first", at.Add(2*time.Hour)) || !a.FailedKeyProof("second", at.Add(2*time.Hour)) {
		t.Fatal("a shared address attributed another certificate's attempt")
	}
}

func TestDeviceAttemptsBeforeDecision(t *testing.T) {
	w := estWorld(t, 0, store.EnvLab)
	est := w.estProfile("Access points", nil)
	sc, _ := w.profile("Printers", AuthOneTime, nil)
	const marker = "never-copy-this.example.test"
	before := w.count("SELECT count(*) FROM audit_log")
	for i, tc := range []struct {
		profile                          Profile
		method, path, media, body, cause string
		status                           int
	}{
		{est, "POST", "/simpleenroll", "", marker, "password", 401},
		{est, "POST", "/simpleenroll", marker, marker, "content_type", 415},
		{est, "GET", "/simpleenroll", "", marker, "method", 405},
		{est, "POST", "/simplereenroll", "application/pkcs10", "broken", "body", 400},
		{est, "POST", "/simplereenroll", "application/pkcs10", strings.Repeat("x", maxESTBody+1), "size", 413},
		{sc, "POST", "?operation=GetCACaps", "", marker, "method", 405},
		{sc, "GET", "?operation=" + marker, "", marker, "operation", 400},
		{sc, "GET", "?message=" + marker, "", marker, "operation", 400},
		{sc, "GET", "?operation=PKIOperation&message=***", "", marker, "body", 400},
		{sc, "POST", "?operation=PKIOperation", "gzip", marker, "encoding", 415},
		{sc, "POST", "?operation=PKIOperation", pkiType, "broken", "body", 400},
		{sc, "POST", "?operation=PKIOperation", pkiType, strings.Repeat("x", maxMessage+1), "size", 413},
		{sc, "POST", "?operation=PKIOperation", pkiType, marker, "scep_message", 400},
	} {
		w.clk.Advance(time.Minute)
		r := httptest.NewRequest(tc.method, tc.profile.URL+tc.path, strings.NewReader(tc.body))
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:8000", i+1)
		if tc.body == "broken" {
			r.Body = io.NopCloser(errorReader{})
		}
		if tc.media != "" {
			r.SetBasicAuth(marker, marker)
			r.Header.Set("Content-Type", tc.media)
		}
		if tc.media == "gzip" {
			r.Header.Set("Content-Encoding", "gzip")
		}
		rr := httptest.NewRecorder()
		if tc.profile.Protocol == ProtocolEST {
			w.s.ServeEST(rr, r)
		} else {
			w.s.ServeHTTP(rr, r)
		}
		got := w.s.Attempts.Recent()
		if rr.Code != tc.status || len(got) == 0 || got[0].Sources[0].Source != fmt.Sprintf("192.0.2.%d", i+1) || got[0].Cause != tc.cause || got[0].ProfileID != tc.profile.ID || got[0].Message == "" || got[0].NextStep == "" || !got[0].LastAt.Equal(w.clk.Now()) {
			t.Fatalf("case %d: status %d, want %d and %s", i, rr.Code, tc.status, tc.cause)
		}
	}
	raw, err := json.Marshal(w.s.Attempts.Recent())
	w.ok(err)
	if strings.Contains(string(raw), marker) || w.count("SELECT count(*) FROM scep_requests") != 0 || w.count("SELECT count(*) FROM audit_log") != before {
		t.Fatal("attempt exposed client data or wrote to history")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestDeviceAttemptsClearOnSuccess(t *testing.T) {
	w := estWorld(t, 1, store.EnvLab)
	est := w.estProfile("Access points", nil)
	sc, challenge := w.profile("Printers", AuthStatic, nil)
	secret, _ := w.secret(est, 1, "ap.example.test")
	d := w.estDevice(est, "ap.example.test")
	if d.enroll("").status != 401 {
		t.Fatal("expected password challenge")
	}
	at := &w.s.Attempts
	at.record(w.clk.Now(), "127.0.0.1:8000", ProtocolEST, est.ID, "body")
	at.record(w.clk.Now(), "192.0.2.1:8000", ProtocolEST, est.ID, "body")
	at.record(w.clk.Now(), "127.0.0.1:8001", ProtocolSCEP, sc.ID, "method")
	at.record(w.clk.Now(), "127.0.0.1:8002", ProtocolEST, sc.ID, "unavailable")
	if d.enroll(secret).cert == nil {
		t.Fatal("EST enrollment failed")
	}
	if len(at.Recent()) != 3 {
		t.Fatal("successful EST exchange must clear that source and profile only")
	}
	if w.device(sc, 1, "wrong", "printer.example.test").enroll().cert != nil || len(at.Recent()) != 3 {
		t.Fatal("signed SCEP refusal cleared an attempt")
	}
	if w.device(sc, 1, challenge, "printer.example.test").enroll().cert == nil {
		t.Fatal("SCEP enrollment failed")
	}
	rows := at.Recent()
	if len(rows) != 2 || rows[0].Protocol != ProtocolEST || rows[1].Protocol != ProtocolEST ||
		w.count("SELECT count(*) FROM scep_requests WHERE state='issued'") != 2 {
		t.Fatal("successful SCEP response affected a different protocol or enrollment history")
	}
}

func TestDeviceAttemptsAcceptedRenewal(t *testing.T) {
	w, service, p := managed(t, 26)
	service.Issue("first", "laptop.example.test")
	d := w.device(p, 1, "first", "laptop.example.test")
	first := d.enroll()
	if first.cert == nil {
		t.Fatal("initial enrollment failed")
	}
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id, d.challenge = "renewal", "second"
	service.Issue("second", "laptop.example.test")
	service.Fail(succeeded, http.StatusBadGateway)
	w.s.Attempts.record(w.clk.Now(), "127.0.0.1:8000", ProtocolSCEP, p.ID, "body")
	// A PKCSReq signed with the current certificate can be a renewal.
	// Waiting for a report should not leave the earlier failure visible.
	if d.enroll().status != wire.PENDING || w.count("SELECT count(*) FROM scep_requests WHERE message_type='17'") != 1 {
		t.Fatal("expected an accepted renewal waiting for its report")
	}
	if len(w.s.Attempts.Recent()) != 0 {
		t.Fatal("accepted renewal left an earlier failure")
	}
}

func TestDeviceAttemptsFairShare(t *testing.T) {
	var a Attempts
	now := time.Unix(1000, 0)
	a.record(now, "192.0.2.1:1000", ProtocolEST, "quiet", "body")
	for i := range 200 {
		a.record(now, fmt.Sprintf("[2001:db8::%x]:1234", i), ProtocolEST, "busy", "password")
	}
	rows := a.Recent()
	if len(rows) != 2 || rows[0].Count != 200 {
		t.Fatal("one IPv6 network displaced a different profile or counted as many sources")
	}
	if len(rows[0].Sources) != 1 || rows[0].Sources[0].Source != "2001:db8::/64" {
		t.Fatal("expected one /64")
	}
	for i := range 200 {
		a.record(now, fmt.Sprintf("192.0.2.%d:8000", i+1), ProtocolEST, "busy", fmt.Sprintf("cause-%d", i%12))
	}
	rows = a.Recent()
	if len(rows) != 9 || rows[8].ProfileID != "quiet" {
		t.Fatal("one noisy profile displaced another")
	}
	for i := range 200 {
		a.record(now, "192.0.2.1:8000", ProtocolEST, fmt.Sprintf("profile-%d", i), "body")
	}
	if len(a.Recent()) != 50 {
		t.Fatal("tenant limit")
	}
}

func TestDeviceAttemptsBounded(t *testing.T) {
	var a Attempts
	first := time.Unix(1000, 0)
	for n := range 100 {
		for i := range 30 {
			peer := fmt.Sprintf("192.0.2.%d:%d", i+1, 1200+n)
			a.Handshake(first.Add(time.Duration(n)*time.Minute), peer, "tls: invalid signature by the client certificate: invalid")
		}
	}
	a.Handshake(first, "malformed:12", "untrusted")
	if rows := a.Recent(); len(rows) != 1 || rows[0].Count != 3000 || !rows[0].FirstAt.Equal(first) || !rows[0].LastAt.Equal(first.Add(99*time.Minute)) {
		t.Error("30 access points should share one fault with 3,000 attempts")
	}
	var wg sync.WaitGroup
	for j := range 8 {
		wg.Go(func() {
			for n := range 100 {
				addr := fmt.Sprintf("192.0.2.%d:1234", 2+j*25+n%25)
				now := first.Add(time.Duration(n+2) * time.Minute)
				a.Handshake(now, addr, "tls: client offered only unsupported versions: [304]")
				a.Handshake(now, addr, "remote error: tls: bad certificate")
				a.Handshake(now, addr, "some other error")
				a.Missing(now, addr, ProtocolEST)
				a.Missing(now, addr, ProtocolSCEP)
				if len(a.Recent()) > 6 {
					t.Error("too many attempts")
					return
				}
			}
		})
	}
	wg.Wait()
	rows := a.Recent()
	if len(rows) != 6 {
		t.Fatalf("retained %d causes", len(rows))
	}
	for _, r := range rows {
		if r.Cause == "client_key" {
			if r.Count != 3000 || len(r.Sources) != 30 || r.MoreSources {
				t.Fatal("probes displaced a failed proof of the device key")
			}
			for _, source := range r.Sources {
				if source.Count != 100 {
					t.Fatal("wrong per-address count")
				}
			}
		} else if len(r.Sources) != 32 || !r.MoreSources {
			t.Fatal("overflow should be bounded and visible")
		}
	}
}

func TestDeviceAttemptsOverflowAfterSuccess(t *testing.T) {
	var a Attempts
	for i := 1; i <= 33; i++ {
		a.Handshake(time.Unix(1000, 0), fmt.Sprintf("192.0.2.%d:8000", i), "EOF")
	}
	a.clear("192.0.2.1", ProtocolEST, "") // already dropped
	if !a.Recent()[0].MoreSources {
		t.Fatal("a different source removed the warning")
	}
	a.clear("192.0.2.33", ProtocolEST, "")
	if row := a.Recent()[0]; row.MoreSources || row.Count != 31 {
		t.Fatal("warning about a full list remained after a source cleared")
	}
}
