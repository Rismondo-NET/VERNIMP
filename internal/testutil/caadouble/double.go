// Package caadouble provides a recursive DNS stand-in for CAA tests.
package caadouble

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

// Start serves the given records for CAA queries on loopback.
func Start(t *testing.T, records map[string][]string, fail bool) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	answers := make(map[string][]dns.RR, len(records))
	for name, lines := range records {
		for _, line := range lines {
			rr, err := dns.NewRR(line)
			if err != nil {
				t.Fatal(err)
			}
			answers[name] = append(answers[name], rr)
		}
	}
	server := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		response := new(dns.Msg).SetReply(q)
		if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeCAA {
			response.Answer = answers[q.Question[0].Name]
			if fail {
				response.Rcode = dns.RcodeServerFailure
			}
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return listener.Addr().String()
}
