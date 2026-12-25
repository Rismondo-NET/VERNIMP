// Package freeaddress gives tests an address for a listener that has to be
// named before it opens: the settings, the public address and a restart all
// need the same one.
package freeaddress

import (
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
)

// The systems give out ports above these when somebody listens on port 0 or
// dials: Linux from 32768 and Windows from 49152. A port from here is therefore
// not taken by another test between the moment it is chosen and the moment the
// listener opens.
const first, count = 20000, 12000

// Test binaries run beside each other, so each one starts somewhere else.
var next atomic.Uint32

func init() { next.Store(uint32(os.Getpid()) * 97) }

// New returns an address on loopback that nobody uses and that no other call
// in this process has returned.
func New(t testing.TB) string {
	t.Helper()
	var err error
	for range count {
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(first+int(next.Add(1)%count)))
		var l net.Listener
		if l, err = net.Listen("tcp", address); err == nil {
			_ = l.Close()
			return address
		}
	}
	t.Fatalf("no free port: %v", err)
	return ""
}
