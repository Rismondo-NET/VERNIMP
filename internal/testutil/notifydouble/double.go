// Package notifydouble provides loopback-only notification protocol doubles.
package notifydouble

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func certificate(t testing.TB, now time.Time) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Notification double"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type WebRequest struct {
	Header http.Header
	Body   []byte
	Path   string
}

type Webhook struct {
	URL      string
	Roots    string
	mu       sync.Mutex
	requests []WebRequest
}

// StartWebhook records request facts before invoking respond. A slow handler can
// wait on its context; shutdown and client cancellation both release it.
func StartWebhook(t testing.TB, now time.Time, respond func(http.ResponseWriter, *http.Request, int)) *Webhook {
	t.Helper()
	cert, roots := certificate(t, now)
	h := &Webhook{Roots: roots}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		h.mu.Lock()
		h.requests = append(h.requests, WebRequest{r.Header.Clone(), b, r.URL.Path})
		n := len(h.requests)
		h.mu.Unlock()
		if respond == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		respond(w, r, n)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	h.URL = srv.URL
	t.Cleanup(srv.Close)
	return h
}

func (h *Webhook) Requests() []WebRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]WebRequest(nil), h.requests...)
}

type SMTPOptions struct {
	Mode               string // implicit, starttls, or plaintext-only (refusal test)
	Username, Password string
	Reject             bool
	DropFirst          bool
}

type SMTP struct {
	Host          string
	Port          int
	Roots         string
	mu            sync.Mutex
	connections   int
	messages      []string
	recipients    [][]string // of the envelope, one list for each message
	authenticated int
}

func StartSMTP(t testing.TB, now time.Time, opts SMTPOptions) *SMTP {
	t.Helper()
	cert, roots := certificate(t, now)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		l.Close()
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	sm := &SMTP{Host: host, Port: port, Roots: roots}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			sm.mu.Lock()
			sm.connections++
			sm.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				sm.handle(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, opts)
			}()
		}
	}()
	t.Cleanup(func() { cancel(); _ = l.Close(); <-done; wg.Wait() })
	return sm
}

func (s *SMTP) handle(conn net.Conn, conf *tls.Config, o SMTPOptions) {
	secure := o.Mode == "implicit"
	if secure {
		conn = tls.Server(conn, conf)
	}
	p := textproto.NewConn(conn)
	if p.PrintfLine("220 smtp.test ESMTP") != nil {
		return
	}
	authed := o.Username == ""
	var to []string
	for {
		line, err := p.ReadLine()
		if err != nil {
			return
		}
		command, arg, _ := strings.Cut(line, " ")
		switch command {
		case "EHLO", "HELO":
			if !secure && o.Mode == "starttls" {
				_ = p.PrintfLine("250-smtp.test")
				_ = p.PrintfLine("250 STARTTLS")
			} else if secure && o.Username != "" {
				_ = p.PrintfLine("250-smtp.test")
				_ = p.PrintfLine("250 AUTH PLAIN")
			} else {
				_ = p.PrintfLine("250 smtp.test")
			}
		case "STARTTLS":
			if secure || o.Mode != "starttls" {
				_ = p.PrintfLine("502 TLS unavailable")
				continue
			}
			if p.PrintfLine("220 Start TLS") != nil {
				return
			}
			conn = tls.Server(conn, conf)
			secure = true
			p = textproto.NewConn(conn)
		case "AUTH":
			const prefix = "PLAIN "
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(arg, prefix))
			authed = secure && strings.HasPrefix(arg, prefix) && err == nil && string(raw) == "\x00"+o.Username+"\x00"+o.Password
			if authed {
				s.mu.Lock()
				s.authenticated++
				s.mu.Unlock()
				_ = p.PrintfLine("235 authenticated")
			} else {
				_ = p.PrintfLine("535 refused %s", o.Password)
			}
		case "MAIL", "RCPT":
			if !secure || !authed {
				_ = p.PrintfLine("530 TLS and authentication required")
				continue
			}
			if command == "MAIL" {
				to = nil
			} else if _, address, ok := strings.Cut(arg, "<"); ok {
				address, _, _ = strings.Cut(address, ">")
				to = append(to, address)
			}
			_ = p.PrintfLine("250 accepted")
		case "DATA":
			if !secure || !authed {
				_ = p.PrintfLine("530 TLS and authentication required")
				continue
			}
			if p.PrintfLine("354 end with a dot") != nil {
				return
			}
			b, err := p.ReadDotBytes()
			if err != nil {
				return
			}
			if o.Reject {
				_ = p.PrintfLine("550 rejected %s", o.Password)
				continue
			}
			s.mu.Lock()
			s.messages = append(s.messages, string(b))
			s.recipients = append(s.recipients, to)
			n := len(s.messages)
			s.mu.Unlock()
			if o.DropFirst && n == 1 {
				return
			}
			_ = p.PrintfLine("250 queued")
		case "QUIT":
			_ = p.PrintfLine("221 bye")
			return
		default:
			_ = p.PrintfLine("502 %s", fmt.Sprint("not supported"))
		}
	}
}

func (s *SMTP) Snapshot() (connections, authenticated int, messages []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connections, s.authenticated, append([]string(nil), s.messages...)
}

// Recipients of the envelope, one list for each accepted message.
func (s *SMTP) Recipients() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]string(nil), s.recipients...)
}
