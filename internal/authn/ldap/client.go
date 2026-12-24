package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	protocol "github.com/go-ldap/ldap/v3"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type Cause string

func (c Cause) Error() string { return string(c) }

const (
	InvalidCredentials Cause = "ldap_invalid_credentials"
	AccountRestriction Cause = "ldap_account_restriction"
	Unreachable        Cause = "ldap_server_unreachable"
	TLSFailure         Cause = "ldap_tls_failure"
	Timeout            Cause = "ldap_timeout"
	ServiceBindFailed  Cause = "ldap_service_bind_failed"
	LookupFailed       Cause = "ldap_lookup_failed"
	GroupIdentity      Cause = "ldap_group_identity"
	NoRole             Cause = "ldap_no_mapped_group"
	// AddressRefused is reported only where Policy limits a tenant. It does not
	// tell a refused address from a name without one.
	AddressRefused Cause = "ldap_address_refused"
)

type Client struct {
	Guard netguard.Guard
	Clock clock.Clock
	// Policy limits the addresses further than to the configured servers.
	Policy netguard.Policy
	// timeout is the total I/O budget per server; tests can shorten it.
	timeout time.Duration
}

// maxAnswers bounds what one connection to a directory server may send, TLS
// included. A sign-in reads a few short entries. The room is for servers that
// send long membership lists although nobody asked for them: a thousand groups
// of a person and a full range of a group's members fit several times.
//
// The protocol library has no limit of its own and turns every element of an
// answer into an object, at worst about a hundred bytes of memory for one byte
// received. So this is also the limit for the memory of one connection.
const maxAnswers = 1 << 20

// limitedConn fails the connection of a server that sends more than maxAnswers.
type limitedConn struct {
	net.Conn
	left     int // one goroutine reads at a time
	exceeded atomic.Bool
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		c.exceeded.Store(true)
		return 0, errors.New("the directory server sent too much")
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

type Identity struct {
	Login    string            `json:"-"`
	Subject  string            `json:"-"`
	DN       string            `json:"dn"`
	GroupIDs map[string]string `json:"-"`
	directory.Result
}

func (c Client) Verify(ctx context.Context, cfg Config, username string, password, credential vault.Secret, pinned map[string]string) (Identity, error) {
	return c.authenticate(ctx, cfg, username, password, credential, pinned, verify)
}

// Lookup reads who a person is and their groups with the service account. It
// checks no password, so it never signs anybody in.
func (c Client) Lookup(ctx context.Context, cfg Config, username string, credential vault.Secret, pinned map[string]string) (Identity, error) {
	if cfg.Mode != SearchBind {
		return Identity{}, LookupFailed
	}
	return c.authenticate(ctx, cfg, username, vault.Secret{}, credential, pinned, lookup)
}

// purpose is what a connection to the directory is for.
type purpose int

const (
	verify purpose = iota
	test
	lookup
)

// Test verifies an account and learns the IDs of newly configured groups.
// Previously tested IDs must still match.
func (c Client) Test(ctx context.Context, cfg Config, username string, password, credential vault.Secret, pinned map[string]string) (Identity, error) {
	return c.authenticate(ctx, cfg, username, password, credential, pinned, test)
}

func (c Client) authenticate(ctx context.Context, cfg Config, username string, password, credential vault.Secret, pinned map[string]string, what purpose) (Identity, error) {
	login := cfg.login(username)
	if login == "" || what != lookup && !ValidPassword(password) {
		return Identity{}, InvalidCredentials
	}
	rootCAs, err := roots(cfg.CAPEM)
	if err != nil {
		return Identity{}, TLSFailure
	}
	hostAllowlist := make([]string, 0, len(cfg.Servers))
	for _, address := range cfg.Servers {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return Identity{}, Unreachable
		}
		hostAllowlist = append(hostAllowlist, host)
	}
	policy := c.Policy
	policy.Hosts = hostAllowlist
	dialer := c.Guard.Dialer(policy)
	var last error = Unreachable
	for i, address := range cfg.Servers {
		who, err := c.verifyServer(ctx, dialer, address, hostAllowlist[i], rootCAs, cfg, login, password, credential, pinned, what)
		if ctx.Err() != nil {
			return Identity{}, ctx.Err()
		}
		if err != Unreachable && err != Timeout && err != TLSFailure && err != AddressRefused {
			return who, err
		}
		// Prefer a TLS or timeout diagnosis over a later connection refusal.
		if last == Unreachable || err == TLSFailure {
			last = err
		}
	}
	return Identity{}, last
}

func (c Client) verifyServer(ctx context.Context, dialer *netguard.Dialer, address, host string, roots *x509.CertPool, cfg Config, login string, password, credential vault.Secret, pinned map[string]string, what purpose) (Identity, error) {
	budget := c.timeout
	if budget <= 0 {
		budget = 5 * time.Second
	}
	ctx, cancel := clock.WithTimeout(ctx, budget)
	defer cancel()
	dialed, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		if c.Policy.Tenant != nil && (netguard.Refusal(err) != nil || netguard.NoAddress(err)) {
			return Identity{}, AddressRefused
		}
		return Identity{}, transportError(ctx, err, Unreachable)
	}
	raw := &limitedConn{Conn: dialed, left: maxAnswers}
	defer raw.Close()
	// Closing from the context callback makes the deadline observable before
	// go-ldap turns a socket error into an untyped response error.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	config := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12, Time: c.Clock.Now}
	var wire net.Conn = raw
	if cfg.Transport != StartTLS {
		secure := tls.Client(raw, config)
		if err := secure.HandshakeContext(ctx); err != nil {
			return Identity{}, transportError(ctx, err, TLSFailure)
		}
		wire = secure
	}
	conn := protocol.NewConn(wire, cfg.Transport != StartTLS)
	conn.Start()
	defer conn.Close()
	if cfg.Transport == StartTLS {
		if err := conn.StartTLS(config); err != nil {
			return Identity{}, transportError(ctx, err, TLSFailure)
		}
	}
	who, err := verifyBound(conn, cfg, login, password, credential, pinned, what)
	if raw.exceeded.Load() {
		return Identity{}, LookupFailed // not a reason to ask the next server
	}
	if ctx.Err() != nil {
		return Identity{}, Timeout
	}
	return who, err
}

func transportError(ctx context.Context, err error, fallback Cause) Cause {
	var timeout net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return Timeout
	}
	return fallback
}

func ldapError(err error, fallback Cause) Cause {
	var known Cause
	if errors.As(err, &known) {
		return known
	}
	var wire *protocol.Error
	if !errors.As(err, &wire) {
		return Unreachable
	}
	switch wire.ResultCode {
	case protocol.LDAPResultTimeLimitExceeded, protocol.LDAPResultTimeout:
		return Timeout
	case protocol.ErrorNetwork, protocol.LDAPResultUnavailable, protocol.LDAPResultBusy:
		return Unreachable
	}
	return fallback
}

func bind(conn *protocol.Conn, name string, password vault.Secret, service bool) error {
	// The protocol library takes strings. Keep the conversion at this boundary.
	err := conn.Bind(name, string(password.Reveal()))
	if err == nil {
		return nil
	}
	if service {
		return ldapError(err, ServiceBindFailed)
	}
	if protocol.IsErrorWithCode(err, protocol.LDAPResultInvalidCredentials) {
		return InvalidCredentials
	}
	return ldapError(err, AccountRestriction)
}

func equality(attribute, value string) string {
	return "(" + attribute + "=" + protocol.EscapeFilter(value) + ")"
}

func search(conn *protocol.Conn, base string, scope int, filter string, attrs []string) ([]*protocol.Entry, error) {
	result, err := conn.Search(protocol.NewSearchRequest(base, scope, protocol.NeverDerefAliases, 2, 4, false, filter, attrs, nil))
	if err != nil {
		return nil, err
	}
	// Active Directory adds a reference to its other partitions to every search
	// from the domain down. They name other directories and are not followed. Only
	// entries of this server count, and the callers refuse a search without one.
	return result.Entries, nil
}

func exactlyOne(conn *protocol.Conn, base string, scope int, filter string, attrs []string) (*protocol.Entry, error) {
	entries, err := search(conn, base, scope, filter, attrs)
	if err != nil {
		return nil, ldapError(err, LookupFailed)
	}
	if len(entries) != 1 {
		return nil, LookupFailed
	}
	dn, ok := parseDN(entries[0].DN)
	root, rootOK := parseDN(base)
	if !ok || !rootOK || (!root.EqualFold(dn) && (scope != protocol.ScopeWholeSubtree || !root.AncestorOfFold(dn))) {
		return nil, LookupFailed
	}
	return entries[0], nil
}

var uuid = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)

func identity(entry *protocol.Entry, mode string) string {
	if mode == ADUPN {
		values := entry.GetEqualFoldRawAttributeValues("objectGUID")
		if len(values) == 1 && len(values[0]) == 16 {
			return hex.EncodeToString(values[0])
		}
		return ""
	}
	for _, attribute := range []string{"entryUUID", "ipaUniqueID"} {
		values := entry.GetEqualFoldAttributeValues(attribute)
		if len(values) == 1 && uuid.MatchString(values[0]) {
			return strings.ToLower(values[0])
		}
	}
	return ""
}

func confirmBoundADUser(conn *protocol.Conn, user *protocol.Entry) error {
	reply, err := conn.WhoAmI(nil)
	if err != nil {
		return ldapError(err, AccountRestriction)
	}
	kind, name, _ := strings.Cut(reply.AuthzID, ":")
	switch kind {
	case "dn":
		bound, ok := parseDN(name)
		found, valid := parseDN(user.DN)
		if ok && valid && bound.EqualFold(found) {
			return nil
		}
	case "u":
		// Compare the qualified AD name, including the domain. Two domains
		// can contain different accounts with the same sAMAccountName.
		names := user.GetEqualFoldAttributeValues("msDS-PrincipalName")
		domain, account, qualified := strings.Cut(name, `\`)
		if qualified && domain != "" && account != "" && len(names) == 1 && strings.EqualFold(name, names[0]) {
			return nil
		}
	}
	return AccountRestriction
}

func verifyBound(conn *protocol.Conn, cfg Config, login string, password, credential vault.Secret, pinned map[string]string, what purpose) (Identity, error) {
	var user *protocol.Entry
	var err error
	switch cfg.Mode {
	case ADUPN:
		if err := bind(conn, login, password, false); err != nil {
			return Identity{}, err
		}
		user, err = exactlyOne(conn, cfg.BaseDN, protocol.ScopeWholeSubtree, equality("userPrincipalName", login), []string{"objectGUID", "msDS-PrincipalName"})
		if err == nil {
			err = confirmBoundADUser(conn, user)
		}
	case SearchBind:
		bindDN, bindPassword, ok := splitCredential(credential)
		if !ok {
			return Identity{}, ServiceBindFailed
		}
		defer bindPassword.Zero()
		if err := bind(conn, bindDN, bindPassword, true); err != nil {
			return Identity{}, err
		}
		filter := equality(cfg.UserAttribute, login)
		attrs := []string{"entryUUID", "ipaUniqueID"}
		found, err := exactlyOne(conn, cfg.BaseDN, protocol.ScopeWholeSubtree, filter, attrs)
		if err != nil {
			return Identity{}, err
		}
		entryDN, _ := parseDN(found.DN)
		serviceDN, _ := parseDN(bindDN)
		if entryDN.EqualFold(serviceDN) {
			return Identity{}, AccountRestriction
		}
		if what == lookup {
			user = found
			break
		}
		if err := bind(conn, found.DN, password, false); err != nil {
			return Identity{}, err
		}
		// Read authorization facts as the authenticated user. Confirm that the
		// entry did not change identity between the lookup and the bind.
		user, err = exactlyOne(conn, found.DN, protocol.ScopeBaseObject, filter, attrs)
		if err == nil && identity(found, cfg.Mode) != identity(user, cfg.Mode) {
			return Identity{}, LookupFailed
		}
	default:
		return Identity{}, LookupFailed
	}
	if err != nil {
		return Identity{}, err
	}
	subject := identity(user, cfg.Mode)
	if subject == "" {
		return Identity{}, LookupFailed
	}
	matched, groupIDs, err := memberships(conn, cfg, user, pinned, what == test)
	if err != nil {
		return Identity{}, err
	}
	result := directory.Match(cfg.Groups, func(group string) bool { return slices.Contains(matched, group) })
	who := Identity{DN: user.DN, Login: login, Subject: subject, GroupIDs: groupIDs, Result: result}
	if result.Role == "" {
		return who, NoRole
	}
	return who, nil
}

func memberships(conn *protocol.Conn, cfg Config, user *protocol.Entry, pinned map[string]string, testing bool) ([]string, map[string]string, error) {
	var matched []string
	var enrolled map[string]string
	if testing {
		enrolled = make(map[string]string, len(cfg.Groups))
	}
	attr := cfg.GroupAttribute
	attrs := []string{"entryUUID", "ipaUniqueID"}
	if cfg.Mode == ADUPN {
		attr = "member:1.2.840.113556.1.4.1941:"
		attrs = []string{"objectGUID"}
	}
	for _, m := range cfg.Groups {
		pin := pinned[m.Group]
		if testing {
			id, err := groupID(conn, cfg.Mode, m.Group, "(objectClass=*)", attrs)
			if err != nil {
				return nil, nil, err
			}
			if id == "" || (pin != "" && id != pin) {
				return nil, nil, GroupIdentity
			}
			pin, enrolled[m.Group] = id, id
		}
		if pin == "" {
			continue
		}
		inGroup, err := groupMatches(conn, cfg.Mode, attr, user.DN, m.Group, pin, attrs)
		if err != nil {
			return nil, nil, err
		}
		if inGroup {
			matched = append(matched, m.Group)
		}
	}
	return matched, enrolled, nil
}

func baseEntry(conn *protocol.Conn, base, filter string, attrs []string) (*protocol.Entry, error) {
	entries, err := search(conn, base, protocol.ScopeBaseObject, filter, attrs)
	if protocol.IsErrorWithCode(err, protocol.LDAPResultNoSuchObject) {
		return nil, nil
	}
	if err != nil {
		return nil, ldapError(err, LookupFailed)
	}
	if len(entries) == 0 {
		return nil, nil
	}
	if len(entries) == 1 {
		got, ok := parseDN(entries[0].DN)
		want, valid := parseDN(base)
		if ok && valid && got.EqualFold(want) {
			return entries[0], nil
		}
	}
	return nil, LookupFailed
}

func groupID(conn *protocol.Conn, mode, group, filter string, attrs []string) (string, error) {
	entry, err := baseEntry(conn, group, filter, attrs)
	if err != nil || entry == nil {
		return "", err
	}
	return identity(entry, mode), nil
}

func groupMatches(conn *protocol.Conn, mode, attr, user, group, pin string, attrs []string) (bool, error) {
	if attr != "memberOf" {
		// The same search evaluates membership and returns the group's ID.
		id, err := groupID(conn, mode, group, equality(attr, user), attrs)
		return id == pin, err
	}
	// memberOf is read on a different entry. Check the group on both sides
	// of the membership search so a replacement during the read fails closed.
	before, err := groupID(conn, mode, group, "(objectClass=*)", attrs)
	if err != nil || before != pin {
		return false, err
	}
	entry, err := baseEntry(conn, user, equality(attr, group), []string{"1.1"})
	if err != nil || entry == nil {
		return false, err
	}
	after, err := groupID(conn, mode, group, "(objectClass=*)", attrs)
	return after == pin, err
}
