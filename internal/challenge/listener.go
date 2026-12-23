package challenge

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
)

const (
	maxConnections = 256
	// maxPerSource holds one client on the internet to a few connections. A
	// private address can be the proxy or the forwarder that every request comes
	// through, so it gets half of them. The other half stays for everyone else.
	maxPerSource        = 16
	maxPerPrivateSource = maxConnections / 2
	// connectionTime is all a validation request needs.
	connectionTime = 5 * time.Second
)

// Bounded limits the open connections of a public listener. A connection over
// the limit is closed at once.
func Bounded(l net.Listener) *BoundedListener {
	return &BoundedListener{Listener: l, sources: map[string]int{}}
}

type BoundedListener struct {
	net.Listener
	mu      sync.Mutex
	open    int
	sources map[string]int
	full    bool
}

// Full says whether a connection was closed since the last call because too many
// were open in total or from one private address. A client on the internet that
// reaches its own limit keeps nobody else out.
func (b *BoundedListener) Full() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	full := b.full
	b.full = false
	return full
}

func (b *BoundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := b.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source := sourceAddress(conn.RemoteAddr().String())
		key := ratelimit.SourceKey(source)
		a, err := netip.ParseAddr(source)
		if b.enter(key, err == nil && (a.IsPrivate() || a.IsLoopback())) {
			return &boundedConn{Conn: conn, leave: sync.OnceFunc(func() { b.exit(key) })}, nil
		}
		_ = conn.Close()
	}
}

func (b *BoundedListener) enter(key string, private bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := maxPerSource
	if private {
		limit = maxPerPrivateSource
	}
	if b.open >= maxConnections || b.sources[key] >= limit {
		b.full = b.full || private || b.open >= maxConnections
		return false
	}
	b.open++
	b.sources[key]++
	return true
}

func (b *BoundedListener) exit(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.open--
	if b.sources[key]--; b.sources[key] == 0 {
		delete(b.sources, key)
	}
}

type boundedConn struct {
	net.Conn
	leave func()
}

func (c *boundedConn) Close() error {
	c.leave()
	return c.Conn.Close()
}

func sourceAddress(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return host
}

// ServeTLS answers TLS-ALPN-01 on l until ctx ends. The handshake is the whole
// exchange (RFC 8737): nothing is read or written after it.
func (x *Index) ServeTLS(ctx context.Context, l net.Listener) error {
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	config := x.TLSConfig()
	config.Time = x.Clock.Now
	var open sync.WaitGroup
	defer open.Wait()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		open.Go(func() {
			defer conn.Close()
			defer processwork.Contain(ctx, nil)
			ctx, cancel := clock.WithTimeout(ctx, connectionTime)
			defer cancel()
			_ = tls.Server(conn, config).HandshakeContext(ctx)
		})
	}
}
