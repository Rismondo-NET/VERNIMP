// Package syslogdouble receives octet-counted RFC 5424 frames over loopback.
package syslogdouble

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type Receiver struct {
	Host                     string
	Port                     int
	Roots, ClientPEM, KeyPEM string
	Frames                   chan string
	stop                     func()
}

func (r *Receiver) Close() { r.stop() }

func Start(t *testing.T, at time.Time, encrypted, mutual bool) *Receiver {
	t.Helper()
	r := &Receiver{Frames: make(chan string, 8)}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	r.Host, r.Port = addr.IP.String(), addr.Port
	if encrypted {
		server, _, roots, _ := certificate(t, at, x509.ExtKeyUsageServerAuth)
		r.Roots = roots
		cfg := &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS12, Time: func() time.Time { return at }}
		if mutual {
			_, client, certPEM, keyPEM := certificate(t, at, x509.ExtKeyUsageClientAuth)
			r.ClientPEM, r.KeyPEM = certPEM, keyPEM
			cfg.ClientCAs = x509.NewCertPool()
			cfg.ClientCAs.AddCert(client)
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		l = tls.NewListener(l, cfg)
	}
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
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				reader := bufio.NewReader(conn)
				prefix, err := reader.ReadSlice(' ')
				if err != nil {
					return
				}
				count, err := strconv.Atoi(strings.TrimSuffix(string(prefix), " "))
				if err != nil || count < 1 || count > 64<<10 {
					return
				}
				data := make([]byte, count)
				if _, err := io.ReadFull(reader, data); err == nil {
					select {
					case r.Frames <- string(data):
					case <-ctx.Done():
					}
				}
			}()
		}
	}()
	r.stop = sync.OnceFunc(func() { cancel(); _ = l.Close(); <-done; wg.Wait(); close(r.Frames) })
	t.Cleanup(r.Close)
	return r
}

func certificate(t *testing.T, at time.Time, usage x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Syslog double"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, cert, string(certPEM), string(keyPEM)
}
