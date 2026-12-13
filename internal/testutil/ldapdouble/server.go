// Package ldapdouble provides a loopback-only LDAP server for tests.
package ldapdouble

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const (
	Host         = "directory.example.test"
	BaseDN       = "dc=example,dc=test"
	UserDN       = `cn=Alice\, Example,ou=People,` + BaseDN
	GroupDN      = "cn=Operators,ou=Groups," + BaseDN
	LowerGroupDN = "cn=Viewers,ou=Groups," + BaseDN
	GroupUUID    = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	BindDN       = "cn=Reader," + BaseDN
	Login        = "alice"
	Password     = "test-directory-password"
	BindPassword = "test-directory-read-password"
)

type Options struct {
	StartTLS, RejectStartTLS, StallBind, MissingUser, DuplicateUser bool
	IdentityChanged, ServiceAccountEntry, Referral, NoWhoAmI        bool
	ReplaceGroupOnMembership                                        bool
	WhoAmI, ServerName                                              string
}

type Server struct {
	Address, CAPEM                     string
	Connections, PlaintextBinds        atomic.Int32
	Binds                              atomic.Int32
	Mapped, LowerMapped, GroupReplaced atomic.Bool
}

// Resolver maps only the test server's name to loopback.
type Resolver struct{}

func (Resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host != Host {
		return nil, &net.DNSError{Err: "unknown test host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func Start(t *testing.T, clk clock.Clock, opt Options) *Server {
	t.Helper()
	cert, ca := certificate(t, clk, opt.ServerName)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := &Server{Address: net.JoinHostPort(Host, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)), CAPEM: ca}
	out.Mapped.Store(true)
	var mu sync.Mutex
	conns := map[net.Conn]bool{}
	done := make(chan struct{})
	var active sync.WaitGroup
	go func() {
		defer close(done)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			out.Connections.Add(1)
			mu.Lock()
			conns[raw] = true
			mu.Unlock()
			active.Go(func() {
				defer func() {
					_ = raw.Close()
					mu.Lock()
					delete(conns, raw)
					mu.Unlock()
				}()
				out.serve(raw, cfg, opt)
			})
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		active.Wait()
	})
	return out
}

func certificate(t *testing.T, clk clock.Clock, serverName string) (tls.Certificate, string) {
	t.Helper()
	makeKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	now := clk.Now()
	rootKey, leafKey := makeKey(), makeKey()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if serverName == "" {
		serverName = Host
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{serverName}, NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
}

func (s *Server) serve(raw net.Conn, cfg *tls.Config, opt Options) {
	var conn net.Conn = raw
	secure := !opt.StartTLS
	if secure {
		conn = tls.Server(raw, cfg)
	}
	var bound string
	for {
		packet, err := ber.ReadPacket(conn)
		if err != nil || len(packet.Children) != 2 {
			return
		}
		id, op := packet.Children[0], packet.Children[1]
		switch op.Tag {
		case ldap.ApplicationExtendedRequest:
			if secure && len(op.Children) == 1 && op.Children[0].Data.String() == ldap.ControlTypeWhoAmI {
				if opt.NoWhoAmI || bound == "" {
					if !reply(conn, id, resultPacket(ldap.ApplicationExtendedResponse, ldap.LDAPResultUnwillingToPerform)) {
						return
					}
					continue
				}
				name := opt.WhoAmI
				if name == "" {
					name = `u:EXAMPLE\alice`
				}
				result := resultPacket(ldap.ApplicationExtendedResponse, ldap.LDAPResultSuccess)
				result.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, name, ""))
				if !reply(conn, id, result) {
					return
				}
				continue
			}
			result := ldap.LDAPResultSuccess
			if secure || opt.RejectStartTLS || len(op.Children) != 1 || op.Children[0].Data.String() != "1.3.6.1.4.1.1466.20037" {
				result = ldap.LDAPResultUnwillingToPerform
			}
			if !reply(conn, id, resultPacket(ldap.ApplicationExtendedResponse, result)) {
				return
			}
			if result == ldap.LDAPResultSuccess {
				conn, secure = tls.Server(raw, cfg), true
			}
		case ldap.ApplicationBindRequest:
			if !secure {
				s.PlaintextBinds.Add(1)
				return
			}
			s.Binds.Add(1)
			if opt.StallBind {
				continue
			}
			bound = ""
			name, password := op.Children[1].Data.String(), op.Children[2].Data.String()
			if (name == BindDN && password == BindPassword) || ((name == UserDN || name == Login+"@example.test") && password == Password) {
				bound = name
			}
			result := ldap.LDAPResultSuccess
			if bound == "" {
				result = ldap.LDAPResultInvalidCredentials
			}
			if !reply(conn, id, resultPacket(ldap.ApplicationBindResponse, result)) {
				return
			}
		case ldap.ApplicationSearchRequest:
			if !secure || bound == "" || !s.search(conn, id, op, bound, opt) {
				return
			}
		default:
			return
		}
	}
}

func (s *Server) search(conn net.Conn, id, op *ber.Packet, bound string, opt Options) bool {
	base := op.Children[0].Data.String()
	scope, _ := op.Children[1].Value.(int64)
	filter, _ := ldap.DecompileFilter(op.Children[6])
	attributes := map[string]string{"objectGUID": strings.Repeat("a", 16), "entryUUID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		"msDS-PrincipalName": `EXAMPLE\alice`, "sAMAccountName": Login}
	if opt.IdentityChanged && bound == UserDN {
		attributes["entryUUID"] = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	}
	isUser := (base == BaseDN && scope == ldap.ScopeWholeSubtree &&
		((bound == Login+"@example.test" && filter == "(userPrincipalName=alice@example.test)") ||
			(bound == BindDN && filter == "(uid=alice)"))) ||
		(base == UserDN && scope == ldap.ScopeBaseObject && bound == UserDN && filter == "(uid=alice)")
	membership := (base == GroupDN || base == LowerGroupDN) && scope == ldap.ScopeBaseObject &&
		((bound == Login+"@example.test" && filter == "(member:1.2.840.113556.1.4.1941:="+ldap.EscapeFilter(UserDN)+")") ||
			(bound == UserDN && (filter == "(member="+ldap.EscapeFilter(UserDN)+")" || filter == "(uniqueMember="+ldap.EscapeFilter(UserDN)+")")))
	if isUser && !opt.MissingUser {
		dn := UserDN
		if opt.ServiceAccountEntry && bound == BindDN {
			dn = BindDN
		}
		if !reply(conn, id, entry(dn, attributes)) {
			return false
		}
		if opt.Referral {
			ref := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultReference, nil, "")
			ref.AppendChild(octet("ldap://referral.example.test/" + BaseDN))
			if !reply(conn, id, ref) {
				return false
			}
		}
		if opt.DuplicateUser && !reply(conn, id, entry("cn=Another,"+BaseDN, attributes)) {
			return false
		}
	}
	if (base == GroupDN || base == LowerGroupDN) && scope == ldap.ScopeBaseObject {
		mapped := (base == GroupDN && s.Mapped.Load()) || (base == LowerGroupDN && s.LowerMapped.Load())
		if filter == "(objectClass=*)" || (membership && mapped) {
			uuid, guid := GroupUUID, strings.Repeat("b", 16)
			if base == LowerGroupDN {
				uuid, guid = "dddddddd-dddd-dddd-dddd-dddddddddddd", strings.Repeat("d", 16)
			} else if s.GroupReplaced.Load() {
				uuid, guid = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", strings.Repeat("e", 16)
			}
			if !reply(conn, id, entry(base, map[string]string{"entryUUID": uuid, "objectGUID": guid})) {
				return false
			}
		}
	}
	if base == UserDN && scope == ldap.ScopeBaseObject && bound == UserDN {
		member := (s.Mapped.Load() && filter == "(memberOf="+ldap.EscapeFilter(GroupDN)+")") ||
			(s.LowerMapped.Load() && filter == "(memberOf="+ldap.EscapeFilter(LowerGroupDN)+")")
		if member {
			if opt.ReplaceGroupOnMembership {
				s.GroupReplaced.Store(true)
			}
			if !reply(conn, id, entry(UserDN, attributes)) {
				return false
			}
		}
	}
	return reply(conn, id, resultPacket(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess))
}

func resultPacket(tag ber.Tag, result int) *ber.Packet {
	out := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	out.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, result, ""))
	out.AppendChild(octet(""))
	out.AppendChild(octet(""))
	return out
}

func entry(dn string, attributes map[string]string) *ber.Packet {
	out := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	out.AppendChild(octet(dn))
	list := ber.NewSequence("")
	for key, value := range attributes {
		attr := ber.NewSequence("")
		attr.AppendChild(octet(key))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		values.AppendChild(octet(value))
		attr.AppendChild(values)
		list.AppendChild(attr)
	}
	out.AppendChild(list)
	return out
}

func octet(value string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")
}

func reply(conn net.Conn, id, body *ber.Packet) bool {
	packet := ber.NewSequence("")
	packet.AppendChild(id)
	packet.AppendChild(body)
	_, err := conn.Write(packet.Bytes())
	return err == nil
}
