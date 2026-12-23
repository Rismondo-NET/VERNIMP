package ldap

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestVerifiedDirectoryBinds(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	client := Client{Guard: netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}, Clock: clk}
	dn := vault.SecretString(ldapdouble.BindDN)
	bindPassword := vault.SecretString(ldapdouble.BindPassword)
	defer dn.Zero()
	defer bindPassword.Zero()
	secret, err := ServiceCredential(dn, bindPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Zero()
	cfgFor := func(s *ldapdouble.Server) Config {
		return Config{Servers: []string{s.Address}, CAPEM: s.CAPEM, Transport: LDAPS,
			Mode: ADUPN, UPNSuffix: "example.test", BaseDN: ldapdouble.BaseDN,
			Groups: []store.GroupRole{{Group: ldapdouble.GroupDN, DisplayName: "Operators", Role: "operator"}}}
	}
	okPassword := vault.SecretString(ldapdouble.Password)
	defer okPassword.Zero()

	for _, tc := range []struct {
		name, mode, membership                 string
		opt                                    ldapdouble.Options
		noGroup, wrongPassword, wrongCA, empty bool
		want                                   Cause
	}{
		{name: "AD transitive group", mode: ADUPN},
		{name: "search bind memberOf", mode: SearchBind, membership: "memberOf"},
		{name: "search bind member", mode: SearchBind, membership: "member"},
		{name: "search bind uniqueMember", mode: SearchBind, membership: "uniqueMember"},
		{name: "StartTLS", mode: ADUPN, opt: ldapdouble.Options{StartTLS: true}},
		{name: "rejected StartTLS", mode: ADUPN, opt: ldapdouble.Options{StartTLS: true, RejectStartTLS: true}, want: TLSFailure},
		{name: "wrong CA", mode: ADUPN, wrongCA: true, want: TLSFailure},
		{name: "wrong CA after StartTLS", mode: ADUPN, opt: ldapdouble.Options{StartTLS: true}, wrongCA: true, want: TLSFailure},
		{name: "empty password", mode: ADUPN, empty: true, want: InvalidCredentials},
		{name: "wrong password", mode: ADUPN, wrongPassword: true, want: InvalidCredentials},
		{name: "wrong password search bind", mode: SearchBind, membership: "memberOf", wrongPassword: true, want: InvalidCredentials},
		{name: "missing user", mode: SearchBind, membership: "memberOf", opt: ldapdouble.Options{MissingUser: true}, want: LookupFailed},
		{name: "duplicate user", mode: ADUPN, opt: ldapdouble.Options{DuplicateUser: true}, want: LookupFailed},
		{name: "identity changed between lookup and bind", mode: SearchBind, membership: "memberOf", opt: ldapdouble.Options{IdentityChanged: true}, want: LookupFailed},
		{name: "references to other partitions", mode: ADUPN, opt: ldapdouble.Options{Referral: true}},
		{name: "references without an entry", mode: SearchBind, membership: "memberOf", opt: ldapdouble.Options{Referral: true, MissingUser: true}, want: LookupFailed},
		{name: "service account cannot sign in", mode: SearchBind, membership: "memberOf", opt: ldapdouble.Options{ServiceAccountEntry: true}, want: AccountRestriction},
		{name: "wrong hostname under the right CA", mode: ADUPN, opt: ldapdouble.Options{ServerName: "another.example.test"}, want: TLSFailure},
		{name: "same account name in another domain from WhoAmI", mode: ADUPN, opt: ldapdouble.Options{WhoAmI: `u:OTHER\alice`}, want: AccountRestriction},
		{name: "WhoAmI unavailable", mode: ADUPN, opt: ldapdouble.Options{NoWhoAmI: true}, want: AccountRestriction},
		{name: "WhoAmI returns the entry DN", mode: ADUPN, opt: ldapdouble.Options{WhoAmI: "dn:" + ldapdouble.UserDN}},
		{name: "no mapped group", mode: ADUPN, noGroup: true, want: NoRole},
		{name: "bind deadline", mode: ADUPN, opt: ldapdouble.Options{StallBind: true}, want: Timeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := ldapdouble.Start(t, clk, tc.opt)
			server.Mapped.Store(!tc.noGroup)
			cfg := cfgFor(server)
			cfg.Mode, cfg.GroupAttribute = tc.mode, tc.membership
			if tc.opt.StartTLS {
				cfg.Transport = StartTLS
			}
			if tc.wrongCA {
				cfg.CAPEM = ldapdouble.Start(t, clk, ldapdouble.Options{}).CAPEM
			}
			cfg, err := cfg.Normalize()
			if err != nil {
				t.Fatal(err)
			}
			password := okPassword
			if tc.wrongPassword {
				password = vault.SecretString("deliberately-wrong")
				defer password.Zero()
			}
			if tc.empty {
				password = vault.Secret{}
			}
			c := client
			if tc.opt.StallBind {
				c.timeout = 150 * time.Millisecond
			}
			who, err := c.Test(t.Context(), cfg, ldapdouble.Login, password, secret, nil)
			if tc.want == "" {
				if err != nil || who.Subject == "" || who.DN != ldapdouble.UserDN || who.Role != authz.Operator || len(who.MatchedGroups) != 1 {
					t.Fatalf("verified directory result %+v, error %v", who, err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.empty && server.Connections.Load() != 0 {
				t.Fatal("empty password opened a connection")
			}
			if server.PlaintextBinds.Load() != 0 {
				t.Fatal("directory password was sent before TLS")
			}
			if tc.opt.ServiceAccountEntry && server.Binds.Load() != 1 {
				t.Fatal("the service account was tried as an interactive user")
			}
		})
	}

	t.Run("a second server can answer after connection refusal", func(t *testing.T) {
		server := ldapdouble.Start(t, clk, ldapdouble.Options{})
		down, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, err := net.SplitHostPort(down.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := down.Close(); err != nil {
			t.Fatal(err)
		}
		cfg := cfgFor(server)
		cfg.Servers = append([]string{net.JoinHostPort(ldapdouble.Host, port)}, cfg.Servers...)
		who, err := client.Test(context.Background(), cfg, ldapdouble.Login, okPassword, vault.Secret{}, nil)
		if err != nil || who.Role != authz.Operator || server.Connections.Load() != 1 {
			t.Fatalf("failover result %+v, error %v", who, err)
		}
	})

	t.Run("bad credentials stop failover", func(t *testing.T) {
		first := ldapdouble.Start(t, clk, ldapdouble.Options{})
		second := ldapdouble.Start(t, clk, ldapdouble.Options{})
		cfg := cfgFor(first)
		cfg.CAPEM += second.CAPEM
		cfg.Servers = append(cfg.Servers, second.Address)
		bad := vault.SecretString("deliberately wrong")
		defer bad.Zero()
		if _, err := client.Verify(t.Context(), cfg, ldapdouble.Login, bad, vault.Secret{}, nil); err != InvalidCredentials {
			t.Fatalf("got %v, want invalid credentials", err)
		}
		if first.Binds.Load() != 1 || second.Connections.Load() != 0 {
			t.Fatal("bad credentials were retried on another server")
		}
	})

	t.Run("missing trust never connects", func(t *testing.T) {
		server := ldapdouble.Start(t, clk, ldapdouble.Options{})
		cfg := cfgFor(server)
		cfg.CAPEM = ""
		if _, err := client.Verify(t.Context(), cfg, ldapdouble.Login, okPassword, vault.Secret{}, nil); err != TLSFailure {
			t.Fatalf("got %v, want TLS failure", err)
		}
		if server.Connections.Load() != 0 {
			t.Fatal("missing CA opened an LDAP connection")
		}
	})

	t.Run("memberOf cannot grant a role when the group changes during the read", func(t *testing.T) {
		server := ldapdouble.Start(t, clk, ldapdouble.Options{ReplaceGroupOnMembership: true})
		cfg := cfgFor(server)
		cfg.Mode, cfg.UserAttribute, cfg.GroupAttribute = SearchBind, "uid", "memberOf"
		pinned := map[string]string{ldapdouble.GroupDN: ldapdouble.GroupUUID}
		if _, err := client.Verify(t.Context(), cfg, ldapdouble.Login, okPassword, secret, pinned); err != NoRole {
			t.Fatalf("got %v, want no role", err)
		}
		if !server.GroupReplaced.Load() {
			t.Fatal("the test did not simulate the replacement")
		}
	})
}

func TestTrustUploadRejectsOtherPEMBlocks(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	server := ldapdouble.Start(t, clk, ldapdouble.Options{})
	cfg := Config{Servers: []string{server.Address}, BaseDN: ldapdouble.BaseDN, UPNSuffix: "example.test",
		CAPEM:  server.CAPEM + "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
		Groups: []store.GroupRole{{Group: ldapdouble.GroupDN, DisplayName: "Operators", Role: "operator"}}}
	if _, err := cfg.Normalize(); err == nil {
		t.Fatal("a mixed CA and key upload was accepted as public settings")
	}
}

// What a directory server sends costs memory here, and with tenants the server
// is a customer's choice. An answer without an end stops the connection early,
// over LDAPS and StartTLS, in every bind mode and for every kind of
// installation. Long lists of a real directory still fit.
func TestAnswersOfDirectoryAreBounded(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	client := Client{Guard: netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}, Clock: clk}
	password, dn, bindPassword := vault.SecretString(ldapdouble.Password), vault.SecretString(ldapdouble.BindDN), vault.SecretString(ldapdouble.BindPassword)
	secret, err := ServiceCredential(dn, bindPassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mode string
		opt  ldapdouble.Options
	}{
		{"endless packet", ADUPN, ldapdouble.Options{Flood: ldapdouble.FloodPacket}},
		{"endless packet after StartTLS", ADUPN, ldapdouble.Options{Flood: ldapdouble.FloodPacket, StartTLS: true}},
		{"endless entries", SearchBind, ldapdouble.Options{Flood: ldapdouble.FloodEntries}},
		{"long lists", ADUPN, ldapdouble.Options{LongLists: true}},
		{"long lists after StartTLS", SearchBind, ldapdouble.Options{LongLists: true, StartTLS: true}},
		{"long lists with a service account", SearchBind, ldapdouble.Options{LongLists: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := ldapdouble.Start(t, clk, tc.opt)
			// A second server must not get its turn after the first one flooded.
			cfg := Config{Servers: []string{s.Address, s.Address}, CAPEM: s.CAPEM, Transport: LDAPS, Mode: tc.mode, UPNSuffix: "example.test", BaseDN: ldapdouble.BaseDN,
				UserAttribute: "uid", GroupAttribute: "memberOf", Groups: []store.GroupRole{{Group: ldapdouble.GroupDN, DisplayName: "Operators", Role: "operator"}}}
			if tc.opt.StartTLS {
				cfg.Transport = StartTLS
			}
			who, err := client.Test(t.Context(), cfg, ldapdouble.Login, password, secret, nil)
			if tc.opt.Flood == "" {
				if err != nil || who.Role != authz.Operator {
					t.Fatalf("got %+v, %v", who, err)
				}
				return
			}
			if err != LookupFailed || s.Connections.Load() != 1 || s.Flooded.Load() >= ldapdouble.FloodLimit {
				t.Fatalf("%v after %d bytes in %d connections", err, s.Flooded.Load(), s.Connections.Load())
			}
		})
	}
}
