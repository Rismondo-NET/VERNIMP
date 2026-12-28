// Package sshdrain checks that a blocked SFTP client still closes its SSH transport.
package sshdrain

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/sshfixture"
	"golang.org/x/crypto/ssh"
)

// Check runs one client in isolation. The peer sends unsolicited channel
// requests, then waits for the client to disconnect without answering INIT.
func Check(t *testing.T, limit time.Duration, call func(func(context.Context) (net.Conn, error), ssh.Signer)) {
	t.Helper()
	clk := clock.Real()
	before := sshStacks()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	host := sshfixture.Signer(t)
	closed := make(chan bool, 1)
	go func() {
		raw, e := l.Accept()
		if e != nil {
			closed <- false
			return
		}
		defer raw.Close()
		raw.SetDeadline(clk.Now().Add(limit + 3*time.Second))
		closed <- serve(raw, host)
	}()
	done := make(chan struct{})
	start := clk.Now()
	go func() {
		defer close(done)
		call(func(ctx context.Context) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
		}, host)
	}()
	select {
	case <-done:
		if d := clk.Now().Sub(start); d < limit*8/10 || d > limit+1500*time.Millisecond {
			t.Fatalf("returned after %v, want %v", d, limit)
		}
	case <-clk.After(limit + 1500*time.Millisecond):
		t.Fatal("SSH client remained blocked")
	}
	select {
	case ok := <-closed:
		if !ok {
			t.Fatal("peer did not observe disconnect after INIT")
		}
	case <-clk.After(time.Second):
		t.Fatal("connection remained open")
	}
	for range 100 {
		if sshStacks() <= before {
			return
		}
		clk.Sleep(t.Context(), 10*time.Millisecond)
	}
	t.Fatal("SSH goroutines remained after disconnect")
}

func sshStacks() int {
	b := make([]byte, 1<<20)
	n := runtime.Stack(b, true)
	count := 0
	for _, stack := range bytes.Split(b[:n], []byte("\n\n")) {
		if bytes.Contains(stack, []byte("golang.org/x/crypto/ssh.")) {
			count++
		}
	}
	return count
}

func serve(raw net.Conn, host ssh.Signer) bool {
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(host)
	conn, channels, _, e := ssh.NewServerConn(raw, cfg)
	if e != nil {
		return false
	}
	defer conn.Close()
	c := <-channels
	if c == nil || c.ChannelType() != "session" {
		return false
	}
	ch, requests, e := c.Accept()
	if e != nil {
		return false
	}
	req := <-requests
	if req == nil || req.Type != "subsystem" || req.Reply(true, nil) != nil {
		return false
	}
	var init [9]byte
	if _, e = io.ReadFull(ch, init[:]); e != nil {
		return false
	}
	// A malformed exit notification must not stop request draining.
	if _, e = ch.SendRequest("exit-status", false, []byte{0}); e != nil {
		return false
	}
	for range 24 {
		if _, e = ch.SendRequest("notice", false, nil); e != nil {
			return false
		}
	}
	_, e = io.Copy(io.Discard, ch)
	return e == nil
}
