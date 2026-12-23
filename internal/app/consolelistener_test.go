package app

import (
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// slowConn delivers one byte per read and drops the answer.
type slowConn struct {
	net.Conn
	r         interface{ Read([]byte) (int, error) }
	reads     int
	deadlines int
}

func (c *slowConn) Read(p []byte) (int, error)  { c.reads++; return c.r.Read(p) }
func (c *slowConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *slowConn) Close() error                { return nil }
func (c *slowConn) SetDeadline(time.Time) error { c.deadlines++; return nil }
func (c *slowConn) LocalAddr() net.Addr         { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443} }
func (c *slowConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}

// Anyone can send a request head in tiny pieces. The memory it costs must follow
// its size and not the number of pieces. Not parallel, because it measures.
func TestPlainRequestInTinyPiecesCostsLittle(t *testing.T) {
	for _, c := range []struct {
		start string
		size  int
		reads int
	}{{"GET /scep/unknown?message=", 20 << 10, 20 << 10}, {"GET /scep/unknown?message=", 200 << 10, maxPlainEnrollment}, {"GET /other?message=", 20 << 10, maxPlainHead}} {
		denied := 0
		conn := &slowConn{r: iotest.OneByteReader(strings.NewReader(c.start + strings.Repeat("A", c.size-len(c.start))))}
		s := &sniffConn{Conn: conn, l: &httpRedirector{match: func(string) (string, bool) { return "", false }, denied: func(string, string, string) { denied++ },
			enroll: func(*http.Request) *http.Response { t.Error("an incomplete request reached a profile"); return nil }}}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := s.Read(make([]byte, 512)); err != errPlainHTTP {
			t.Fatalf("read = %v", err)
		}
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 4<<20 {
			t.Errorf("%s with %d bytes allocated %d KiB", c.start, c.size, used>>10)
		}
		if conn.reads < c.reads || conn.reads > c.reads+1 || conn.deadlines == 0 || denied != 1 {
			t.Errorf("%s: %d reads, %d deadlines, %d denials", c.start, conn.reads, conn.deadlines, denied)
		}
	}
}
