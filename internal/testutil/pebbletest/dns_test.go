package pebbletest

import (
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestDNSPortReservedUntilActivation(t *testing.T) {
	udp, tcp := listenDNS(t)
	addr := tcp.Addr().String()
	for _, srv := range []*dns.Server{{Net: "tcp", Listener: tcp}, {Net: "udp", PacketConn: udp}} {
		t.Run(srv.Net, func(t *testing.T) {
			// Queue a query before serving. Closing and reopening either socket
			// would discard the queued request, even if the port were still free.
			conn, err := dns.Dial(srv.Net, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			q := new(dns.Msg).SetQuestion("ready.example.test.", dns.TypeA)
			if err := conn.WriteMsg(q); err != nil {
				t.Fatal(err)
			}
			activateDNS(t, srv)
			if err := conn.SetReadDeadline(clock.Real().Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			reply, err := conn.ReadMsg()
			if err != nil || !reply.Response || reply.Id != q.Id {
				t.Fatalf("no matching reply to the queued query: %v", err)
			}
		})
	}
}

// Two servers in one process answer with their own records, whichever started
// last.
func TestDNSServersDoNotShareRecords(t *testing.T) {
	const name = "_acme-challenge.shared.example.test."
	servers := make([]Server, 2)
	for i := range servers {
		servers[i].startDNS(t)
		servers[i].SetTXT(name, strconv.Itoa(i))
	}
	for i := range servers {
		reply, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion(name, dns.TypeTXT), servers[i].DNSAddress)
		if err != nil || len(reply.Answer) != 1 || reply.Answer[0].(*dns.TXT).Txt[0] != strconv.Itoa(i) {
			t.Fatalf("server %d answers %v (%v)", i, reply, err)
		}
	}
}

func TestDNSReadyOnBothTransports(t *testing.T) {
	var s Server
	s.startDNS(t)
	const name = "_acme-challenge.ready.example.test."
	s.SetTXT(name, "ready")
	for _, transport := range []string{"udp", "tcp"} {
		client := dns.Client{Net: transport}
		reply, _, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeTXT), s.DNSAddress)
		if err != nil {
			t.Fatalf("%s query immediately after start: %v", transport, err)
		}
		if len(reply.Answer) != 1 {
			t.Fatalf("%s: got %d answers; want one TXT record", transport, len(reply.Answer))
		}
		txt, ok := reply.Answer[0].(*dns.TXT)
		if !ok || txt.Hdr.Name != name || len(txt.Txt) != 1 || txt.Txt[0] != "ready" {
			t.Errorf("%s: unexpected TXT answer %v", transport, reply.Answer)
		}
	}
}
