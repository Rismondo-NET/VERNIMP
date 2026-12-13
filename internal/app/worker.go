package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// workerNames lists installation hints, never a claim of DNS reachability.
// A public console alias can use a separate certificate from this listener.
func (a *App) workerNames() []string {
	pair := a.console.Load()
	if pair == nil || pair.Leaf == nil {
		return nil
	}
	now := a.Service.Clock.Now()
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return nil
	}
	var names []string
	for _, name := range pair.Leaf.DNSNames {
		if namepolicy.ValidDNSName(name) {
			names = append(names, name)
		}
	}
	return names
}

// workerServer uses the installation's internal server identity, never the
// console's optional managed certificate.
func (a *App) workerServer() *http.Server {
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	handler := a.API.WorkerHandler()
	if a.updateGate != nil {
		handler = a.updateGate.handler(handler, false)
	}
	return &http.Server{Handler: handler, TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, Time: a.Service.Clock.Now,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return a.console.Load(), nil },
		ClientAuth:     tls.RequestClientCert, ClientCAs: roots, SessionTicketsDisabled: true,
	}, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
}

func (a *App) startWorker() (*http.Server, <-chan error, error) {
	if a.Config.WorkerListen == "" || a.CA == nil || a.console.Load() == nil {
		return nil, nil, nil
	}
	l, err := net.Listen("tcp", a.Config.WorkerListen)
	if err != nil {
		return nil, nil, err
	}
	srv := a.workerServer()
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(l, "", "") }()
	return srv, done, nil
}

func (a *App) sweepWorkers(ctx context.Context) {
	for ctx.Err() == nil {
		if err := a.Service.Workers.Sweep(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("worker channel sweep failed")
		}
		if err := a.Service.Clock.Sleep(ctx, 10*time.Second); err != nil {
			return
		}
	}
}
