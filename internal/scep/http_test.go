package scep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestHTTPBoundary(t *testing.T) {
	if _, err := NewLab(nil); err == nil {
		t.Fatal("missing clock accepted")
	}
	h, err := NewLab(clock.Real())
	if err != nil {
		t.Fatal(err)
	}
	s := loopback(t, h)
	for _, tc := range []struct {
		method, query, media string
		body                 []byte
		status               int
	}{
		{"GET", "", "", nil, 400},
		{"GET", "operation=GetNextCACert", "", nil, 400},
		{"GET", "operation=GetCACert&operation=GetCACaps", "", nil, 400},
		{"GET", "operation=GetCACert&message=unknown", "", nil, 400},
		{"GET", "operation=GetCACaps", "", []byte("x"), 400},
		{"POST", "operation=GetCACert", "", nil, 405},
		{"GET", "operation=PKIOperation", "", nil, 405},
		{"GET", "operation=PKIOperation&message=abc", "", nil, 400},
		{"POST", "operation=PKIOperation&message=", pkiType, nil, 400},
		{"POST", "operation=PKIOperation", "text/plain", []byte("x"), 415},
		{"POST", "operation=PKIOperation", pkiType, nil, 400},
		{"POST", "operation=PKIOperation", pkiType, make([]byte, maxMessage+1), 413},
		{"POST", "operation=PKIOperation", pkiType, []byte("untrusted"), 403},
	} {
		exchange(t, s, tc.method, tc.query, tc.media, tc.body, tc.status, "")
	}

	// Exercise non-local identities without ever binding a non-loopback socket.
	for _, tc := range []struct {
		scheme, local, peer, host string
		status                    int
	}{
		{"https", "127.0.0.1", "127.0.0.1", "127.0.0.1:443", 200},
		{"http", "127.0.0.1", "127.0.0.1", "127.0.0.1:443", 403},
		{"https", "127.0.0.1", "192.0.2.1", "127.0.0.1:443", 403},
		{"https", "192.0.2.1", "127.0.0.1", "192.0.2.1:443", 403},
		{"https", "127.0.0.1", "127.0.0.1", "remote.test:443", 403},
	} {
		addr := &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 443}
		ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, addr)
		r := httptest.NewRequestWithContext(ctx, "GET", tc.scheme+"://"+tc.host+Path+"?operation=GetCACert&message=", nil)
		r.RemoteAddr = tc.peer + ":1234"
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%+v got %d", tc, w.Code)
		}
	}
}

func TestRequestBindings(t *testing.T) {
	f := prepare(t, device)
	modified := bytes.Clone(f.csr)
	modified[len(modified)-1] ^= 1
	if _, _, err := Prepare(f.ca, f.signer, f.client, modified); err == nil {
		t.Fatal("invalid CSR signature accepted")
	}
	if _, _, err := Prepare(f.ca, f.ca, f.client, f.csr); err == nil {
		t.Fatal("wrong client identity accepted")
	}
	other, err := NewLab(f.clock)
	if err != nil {
		t.Fatal(err)
	}
	if other.Approve(f.pin, sha256.Sum256(f.csr)) == nil {
		t.Fatal("previous lab approval accepted after restart")
	}
	post(t, loopback(t, other), f.raw, 403)
	f.approve(t)
	f.clock.StepBack(time.Second)
	post(t, f.server, f.raw, 403)
	f.clock.Advance(5*time.Minute + time.Second)
	post(t, f.server, f.raw, 403)

	// Exercise the inner checks independently of the exact HTTP body pin.
	l := f.lab.(*lab)
	l.mu.Lock()
	defer l.mu.Unlock()
	damaged := bytes.Clone(f.raw)
	damaged[len(damaged)-1] ^= 1
	if status, _ := l.process(damaged, f.clock.Now()); status != 403 {
		t.Fatal("bad CMS signature accepted")
	}
	l.pin.csr = sha256.Sum256(modified)
	if status, _ := l.process(f.raw, f.clock.Now()); status != 403 {
		t.Fatal("different CSR accepted")
	}
}
