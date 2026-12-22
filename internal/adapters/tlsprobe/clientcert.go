package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
)

// identity records whether the server proved that it holds the key of its
// certificate, for a service that ends the handshake because the caller has no
// certificate of its own.
//
// crypto/tls asks for a client certificate only after it has checked the
// server's part of the handshake. In TLS 1.3 that is Certificate,
// CertificateVerify and Finished. In TLS 1.2 it is Certificate and the signed
// ServerKeyExchange, which covers the random value of this connection. A TLS
// 1.2 server that leaves out ServerKeyExchange also gets this far. It has
// proved nothing, and the negotiated curve is then missing.
type identity struct{ asked bool }

func (i *identity) watch(c *tls.Config) {
	c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		i.asked = true
		return &tls.Certificate{}, nil // no certificate, which is a valid answer
	}
}

// proven is asked after the handshake has returned.
func (i *identity) proven(s tls.ConnectionState) bool {
	return i.asked && len(s.PeerCertificates) > 0 && (s.Version == tls.VersionTLS13 || s.Version == tls.VersionTLS12 && s.CurveID != 0)
}

// peerEnded reports whether the other side ended the handshake, with an alert
// or by closing the connection. A timeout or an error found on this side is
// not an answer.
func peerEnded(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	op, ok := errors.AsType[*net.OpError](err)
	return ok && !op.Timeout() && op.Op != "local error"
}
