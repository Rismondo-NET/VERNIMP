package app

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// plainPort serves the console's plain HTTP answers on a loopback port.
func plainPort(t *testing.T, enroll func(*http.Request) *http.Response) (string, <-chan struct{}) {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	l := &httpRedirector{Listener: inner, denied: func(string, string, string) {}, enroll: enroll, refusal: []byte("refused"),
		match: func(host string) (string, bool) { return "console.lab.example.test", host != "other.lab.example.test" }}
	t.Cleanup(func() { _ = l.Close() })
	ended := make(chan struct{}, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = c.Read(make([]byte, 1))
				ended <- struct{}{}
			}()
		}
	}()
	return inner.Addr().String(), ended
}

// Windows sends each SCEP request without TLS first and follows the redirect.
// Closing while its body is unread resets the connection, and Windows then
// reports a broken connection instead of following.
func TestPlainRequestWithABodyGetsTheWholeAnswer(t *testing.T) {
	t.Parallel()
	addr, ended := plainPort(t, func(*http.Request) *http.Response { return nil })
	for _, c := range []struct{ name, host, path, want, end string }{
		{"redirect", "console.lab.example.test", "/scep/closed/pkiclient.exe?operation=PKIOperation", "HTTP/1.1 308 ", "\r\n\r\n"},
		{"other path", "console.lab.example.test", "/api/v1/login", "HTTP/1.1 308 ", "\r\n\r\n"},
		{"refused name", "other.lab.example.test", "/scep/closed", "HTTP/1.1 400 ", "\r\n\r\nrefused"},
	} {
		conn, err := net.Dial("tcp", addr)
		splitCheck(t, err)
		splitCheck(t, conn.SetDeadline(clock.Real().Now().Add(8*time.Second)))
		body := bytes.Repeat([]byte("A"), 8<<10)
		_, err = io.WriteString(conn, "POST "+c.path+" HTTP/1.1\r\nHost: "+c.host+"\r\nContent-Length: 8192\r\n\r\n")
		splitCheck(t, err)
		// The answer is on its way before the body is.
		first := make([]byte, 1)
		_, err = io.ReadFull(conn, first)
		splitCheck(t, err)
		for len(body) > 0 {
			n := min(1460, len(body))
			if _, err := conn.Write(body[:n]); err != nil {
				t.Fatalf("%s: the body was cut off with %d bytes left: %v", c.name, len(body), err)
			}
			body = body[n:]
		}
		rest, err := io.ReadAll(conn)
		if answer := string(first) + string(rest); err != nil || !strings.HasPrefix(answer, c.want) || !strings.HasSuffix(answer, c.end) {
			t.Fatalf("%s: answer %q, %v", c.name, answer, err)
		}
		_ = conn.Close()
		<-ended
	}
}

// stepConn records the order in which an answered connection ends.
type stepConn struct {
	slowConn
	steps    []string
	left     int
	deadline time.Time
}

func (c *stepConn) step(name string) {
	if len(c.steps) == 0 || c.steps[len(c.steps)-1] != name {
		c.steps = append(c.steps, name)
	}
}

func (c *stepConn) Read(p []byte) (int, error) {
	if head := c.r.(*strings.Reader); head.Len() > 0 {
		return head.Read(p)
	}
	if c.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.left)
	c.left -= n
	c.step("read")
	return n, nil
}
func (c *stepConn) Write(p []byte) (int, error)   { c.step("answer"); return len(p), nil }
func (c *stepConn) CloseWrite() error             { c.step("end our side"); return nil }
func (c *stepConn) Close() error                  { c.step("close"); return nil }
func (c *stepConn) SetDeadline(t time.Time) error { c.deadline = t; return nil }

// The order does not depend on timing here: answer, end our side, read what is
// left within the bounds, close.
func TestPlainRequestEndsInOrder(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		host        string
		body, after int
	}{{"console.lab.example.test", 8 << 10, 0}, {"other.lab.example.test", 8 << 10, 0}, {"console.lab.example.test", 1 << 30, 1<<30 - maxPlainEnrollment}} {
		conn := &stepConn{left: c.body, slowConn: slowConn{r: strings.NewReader("POST /scep/closed HTTP/1.1\r\nHost: " + c.host + "\r\n\r\n")}}
		s := &sniffConn{Conn: conn, l: &httpRedirector{denied: func(string, string, string) {},
			match: func(host string) (string, bool) { return host, host != "other.lab.example.test" }}}
		if _, err := s.Read(make([]byte, 512)); err != errPlainHTTP {
			t.Fatalf("read = %v", err)
		}
		if got := strings.Join(conn.steps, ", "); got != "answer, end our side, read, close" || conn.left != c.after {
			t.Errorf("%s with %d bytes: %s, %d bytes left", c.host, c.body, got, conn.left)
		}
		if wait := conn.deadline.Sub(clock.Real().Now()); wait > lingerWait {
			t.Errorf("%s: the connection may stay for %v", c.host, wait)
		}
	}
}
