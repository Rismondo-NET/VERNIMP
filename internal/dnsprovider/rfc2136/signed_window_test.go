package rfc2136_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestValidTSIGAnswerOutsideClientWindowIsAnUnknownUpdate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		skew    time.Duration
		unknown bool
	}{
		{"inside window", 2 * time.Minute, false}, {"outside window", -6 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const keyName = "update.example.test."
			material := make([]byte, 32)
			if _, err := rand.Read(material); err != nil {
				t.Fatal(err)
			}
			secret := base64.StdEncoding.EncodeToString(material)
			clk := clock.NewFake(clock.Real().Now())
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := listener.Addr().String()
			var queries, updates atomic.Int32
			started := make(chan struct{})
			srv := &dns.Server{Listener: listener, Net: "tcp", TsigSecret: map[string]string{keyName: secret}, NotifyStartedFunc: func() { close(started) },
				MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
					m := new(dns.Msg)
					m.SetReply(r)
					if r.Opcode == dns.OpcodeUpdate {
						updates.Add(1)
						if r.IsTsig() == nil || w.TsigStatus() != nil {
							t.Error("expected a valid signed test update")
							return
						}
						m.SetTsig(keyName, dns.HmacSHA256, 300, clk.Now().Add(tc.skew).Unix())
					} else {
						queries.Add(1)
					}
					if err := w.WriteMsg(m); err != nil {
						t.Errorf("write answer: %v", err)
					}
				})}
			go func() { _ = srv.ActivateAndServe() }()
			<-started
			t.Cleanup(func() { _ = srv.Shutdown() })
			raw, err := json.Marshal(rfc2136.Credential{Server: addr, KeyName: keyName, Algorithm: "hmac-sha256", Secret: secret})
			if err != nil {
				t.Fatal(err)
			}
			p, err := rfc2136.New(vault.NewSecret(raw), dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clk.Now, Zones: []string{"example.test"}})
			if err != nil {
				t.Fatal(err)
			}
			err = p.Present(t.Context(), name, "test-value")
			if tc.unknown {
				if remote.KindOf(err) != remote.Unknown || cause.Of(err).Code != cause.DNSClockSkew || queries.Load() != 2 {
					t.Fatalf("want unknown plus read-back; err=%v queries=%d", err, queries.Load())
				}
			} else if err != nil || queries.Load() != 1 {
				t.Fatalf("inside window rejected: %v", err)
			}
			if updates.Load() != 1 {
				t.Fatalf("sent %d updates; want one", updates.Load())
			}
		})
	}
}
