package app

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// workerNames lists installation hints, never a claim of reachability. The
// addresses of the certificate count only if it has no DNS name, as after an
// installation with an address alone: its CA can never sign a name later.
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
	if len(names) > 0 {
		return names
	}
	for _, ip := range pair.Leaf.IPAddresses {
		if !ip.IsLoopback() {
			names = append(names, ip.String())
		}
	}
	return names
}

// workerServer uses the installation's internal server identity or that of a
// tenant's agent root, never the console's optional managed certificate.
func (a *App) workerServer() *http.Server {
	handler := a.API.WorkerHandler()
	if a.updateGate != nil {
		handler = a.updateGate.handler(handler, false)
	}
	return &http.Server{Handler: a.logPanics("agents", handler), TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, Time: a.Service.Clock.Now,
		// The server name says which root the agent trusts. Any other name, or
		// none, gets the installation's certificate and nothing that says why.
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if leaf := a.API.AgentRoots.Certificate(hello.ServerName); leaf != nil {
				return leaf, nil
			}
			return a.console.Load(), nil
		},
		// Without ClientCAs: the list goes to every stranger and names roots,
		// and an agent can keep back an identity whose CA is not on it.
		ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true,
	}, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
}

func (a *App) startWorker(requests *runtimeRequests) (*http.Server, <-chan error, error) {
	if a.Config.WorkerListen == "" || a.CA == nil || a.console.Load() == nil {
		return nil, nil, nil
	}
	l, err := net.Listen("tcp", a.Config.WorkerListen)
	if err != nil {
		return nil, nil, err
	}
	srv := a.workerServer()
	requests.protect(srv)
	announceStop(srv)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(l, "", "") }()
	return srv, done, nil
}

func (a *App) sweepWorkers(ctx context.Context) {
	if err := a.Service.Workers.Sweep(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("worker channel sweep failed")
	}
}

// refreshAgentRoots publishes the roots of the tenants' agents, renews their
// server certificates and stops answering for deleted tenants. After an error
// the published ones stay in use and the next pass tries again.
func (a *App) refreshAgentRoots(ctx context.Context) {
	if a.API.AgentRoots == nil {
		return
	}
	if err := a.API.AgentRoots.Refresh(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("the agent root of a tenant could not be prepared", "error", err.Error())
	}
}
