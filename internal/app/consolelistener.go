package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
)

// maxPlainHead bounds the request head read from a client that did not start a
// TLS handshake.
const maxPlainHead = 8 << 10

// plainWait bounds each step with a client that did not start TLS: its request
// head, its body and our answer.
const plainWait = 10 * time.Second

// lingerWait bounds how long an answered connection waits for its client to
// finish.
const lingerWait = 3 * time.Second

// tlsHandshakeRecord is the first byte of a TLS connection: the record type
// "handshake".
const tlsHandshakeRecord = 0x16

// errPlainHTTP ends the connection of a client that spoke plain HTTP after it
// has been answered.
var errPlainHTTP = errors.New("app: the client spoke plain HTTP and was answered without TLS")

// httpRedirector wraps the console's listener so that one port serves TLS and
// answers plain HTTP with a redirect to the same port over TLS. The first byte
// of each connection decides, in that connection's first Read, which runs in
// the server's own goroutine for it; a silent client therefore never blocks
// Accept, and the server's handshake deadline ends it.
type httpRedirector struct {
	net.Listener
	requests *runtimeRequests
	// match says whether a Host header is one of the allowed names and returns
	// the configured spelling of that name.
	match func(hostport string) (string, bool)
	// refusal is the page of a refused name.
	refusal []byte
	// denied records a refused plain-HTTP request.
	denied func(remote, method, path string)
	pki    func(*http.Request) *http.Response
	// enroll answers a SCEP request of a profile that allows plain HTTP. Only
	// these requests are parsed beyond maxPlainHead.
	enroll func(*http.Request) *http.Response
	// stopping tells an enrollment that waits that the server stops. The request
	// is parsed here and has nothing from the server.
	stopping func() bool
	log      *slog.Logger
}

// Accept implements net.Listener.
func (l *httpRedirector) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: c, l: l}, nil
}

// sniffConn hands everything to the TLS layer unchanged when the client begins
// with a handshake record, and otherwise answers one HTTP request and ends.
type sniffConn struct {
	net.Conn
	l       *httpRedirector
	decided bool
	failed  error
}

// Read implements net.Conn.
func (c *sniffConn) Read(p []byte) (int, error) {
	if c.failed != nil {
		return 0, c.failed
	}
	if c.decided {
		return c.Conn.Read(p)
	}
	n, err := c.Conn.Read(p)
	if n == 0 {
		return n, err
	}
	c.decided = true
	if p[0] == tlsHandshakeRecord {
		return n, err
	}
	c.failed = errPlainHTTP
	c.answer(append([]byte(nil), p[:n]...))
	c.linger()
	_ = c.Conn.Close()
	return 0, c.failed
}

// linger ends our side and throws away what the client still sends, within
// bounds, until it closes. Closing with unread data would reset the connection
// and lose the answer: the SCEP client of Windows sends each request without
// TLS first, with its whole body, and must read the redirect.
func (c *sniffConn) linger() {
	half, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok || half.CloseWrite() != nil {
		return
	}
	_ = c.Conn.SetDeadline(clock.Real().Now().Add(lingerWait))
	_, _ = io.CopyN(io.Discard, c.Conn, maxPlainEnrollment)
}

// answer reads the rest of the request head, within its bound, and replies.
func (c *sniffConn) answer(head []byte) {
	defer logPanic(c.l.log, "console_plain_http")
	if g := c.l.requests; g != nil {
		if !g.enter() {
			return
		}
		defer g.leave()
	}
	// The first byte came from Read, under the deadline of the HTTP server.
	c.extend()
	buf, end := make([]byte, 4<<10), []byte("\r\n\r\n")
	for complete := bytes.Contains(head, end); !complete; {
		limit := maxPlainHead
		if bytes.HasPrefix(head, []byte("GET /scep/")) {
			limit = maxPlainEnrollment
		}
		if len(head) >= limit {
			break
		}
		n, err := c.Conn.Read(buf[:min(len(buf), limit-len(head))])
		seen := max(0, len(head)-len(end)+1)
		head = append(head, buf[:n]...)
		complete = bytes.Contains(head[seen:], end)
		if err != nil {
			break
		}
	}
	var req *http.Request
	if bytes.Contains(head, []byte("\r\n\r\n")) {
		if r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head))); err == nil {
			req = r
		}
	}
	remote, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	if req == nil {
		// Unparseable, oversized, or cut off: nobody to redirect.
		c.l.denied(remote, "", "")
		c.refuse(false)
		return
	}
	host, ok := c.l.match(req.Host)
	if !ok {
		c.l.denied(remote, req.Method, req.URL.Path)
		c.refuse(req.Method == http.MethodHead)
		return
	}
	if c.l.pki != nil {
		// Plain PKI bypasses both HTTP handlers. Keep any selected cell
		// admitted through the response write as on the TLS listener.
		scoped, finish := withTenantRequest(req)
		defer finish()
		if response := c.l.pki(scoped); response != nil {
			_ = response.Write(c.Conn)
			return
		}
	}
	if c.l.enroll != nil && strings.HasPrefix(req.URL.Path, "/scep/") && c.enroll(head) {
		return
	}
	// The path and the query come from the request; the scheme, the host and the
	// port never do, so the answer cannot lead anywhere else.
	target := url.URL{Scheme: "https", Host: host, Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
	if _, port, err := net.SplitHostPort(c.LocalAddr().String()); err == nil && port != "443" {
		target.Host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	} else if strings.Contains(host, ":") {
		target.Host = "[" + strings.Trim(host, "[]") + "]"
	}
	if !strings.HasPrefix(target.Path, "/") {
		target.Path, target.RawPath = "/", ""
	}
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 308 Permanent Redirect\r\n")
	b.WriteString("Location: " + target.String() + "\r\n")
	b.WriteString("Content-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n")
	_, _ = c.Conn.Write(b.Bytes())
}

func (c *sniffConn) extend() {
	_ = c.Conn.SetDeadline(clock.Real().Now().Add(plainWait))
}

// enroll reads the request again, this time with its body, and says whether
// it was answered.
func (c *sniffConn) enroll(head []byte) bool {
	body := io.LimitReader(io.MultiReader(bytes.NewReader(head), c.Conn), maxPlainEnrollment+maxPlainHead)
	req, err := http.ReadRequest(bufio.NewReader(body))
	if err != nil {
		return false
	}
	req.RemoteAddr = c.RemoteAddr().String()
	c.extend()
	if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		req.Body = &continued{ReadCloser: req.Body, conn: c.Conn}
	}
	if c.l.stopping != nil {
		req = req.WithContext(serverstop.With(req.Context(), c.l.stopping))
	}
	scoped, finish := withTenantRequest(req)
	defer finish()
	response := c.l.enroll(scoped)
	// Asking Intune may have taken longer than one step.
	c.extend()
	if response == nil {
		return false
	}
	_ = response.Write(c.Conn)
	return true
}

// continued tells a waiting client to send its body once it is wanted.
type continued struct {
	io.ReadCloser
	conn net.Conn
	sent bool
}

func (b *continued) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		if _, err := io.WriteString(b.conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return 0, err
		}
	}
	return b.ReadCloser.Read(p)
}

// refuse answers a name the console does not serve with the branded page, over
// plain HTTP, with no Location.
func (c *sniffConn) refuse(headOnly bool) {
	h := http.Header{}
	httpapi.SetRefusalHeaders(h)
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 400 Bad Request\r\n")
	_ = h.Write(&b)
	b.WriteString("Content-Length: " + strconv.Itoa(len(c.l.refusal)) + "\r\nConnection: close\r\n\r\n")
	if !headOnly {
		b.Write(c.l.refusal)
	}
	_, _ = c.Conn.Write(b.Bytes())
}

// redirectListener wraps the console's listener. stopping comes from announceStop.
func (a *App) redirectListener(l net.Listener, requests *runtimeRequests, stopping func() bool) net.Listener {
	return &httpRedirector{Listener: l, requests: requests, match: a.API.MatchHost, refusal: httpapi.RefusalPage(a.API.PublicURL), pki: a.plainPKI, enroll: a.plainEnrollment, stopping: stopping, log: a.Log,
		denied: func(remote, method, path string) {
			if len(path) > 200 {
				path = path[:200]
			}
			if err := a.Audit.Aggregate(context.Background(), audit.Event{Actor: "anonymous", Action: "request.denied", Outcome: audit.OutcomeDenied,
				Detail: map[string]any{"method": method, "path": path, "status": http.StatusBadRequest, "source": remote, "transport": "plain-http"}}); err != nil {
				a.Log.Error("audit of a refused plain HTTP request failed", "error", err.Error())
			}
		}}
}
