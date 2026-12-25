package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestPolicyDecisions(t *testing.T) {
	lan := Policy{CIDRs: prefixes("192.168.0.0/16")}
	everything := Policy{CIDRs: prefixes("0.0.0.0/0", "::/0")}
	lab := Policy{AllowLoopback: true, PrivateOnly: true, CIDRs: prefixes("0.0.0.0/0")}
	cases := []struct {
		name   string
		p      Policy
		host   string
		addr   string
		refuse bool
	}{
		{"inside allowlist", lan, "h", "192.168.203.126", false},
		{"outside allowlist", lan, "h", "10.0.0.1", true},
		{"loopback without lab allowance", everything, "h", "127.0.0.1", true},
		{"loopback v6 without allowance", everything, "h", "::1", true},
		{"mapped loopback without allowance", everything, "h", "::ffff:127.0.0.1", true},
		{"loopback with lab allowance", lab, "h", "127.0.0.1", false},
		{"cloud metadata", everything, "h", "169.254.169.254", true},
		{"metadata outside link-local", everything, "h", "100.100.100.200", true},
		{"link-local v6", everything, "h", "fe80::1", true},
		{"unspecified", everything, "h", "0.0.0.0", true},
		{"multicast", everything, "h", "224.0.0.1", true},
		{"lab refuses public", lab, "h", "93.184.216.34", true},
		{"lab allows private", lab, "h", "10.1.2.3", false},
		{"exact host", Policy{Hosts: []string{"ca.example"}}, "CA.example.", "93.184.216.34", false},
		{"other host", Policy{Hosts: []string{"ca.example"}}, "evil.example", "93.184.216.34", true},
		{"exact host cannot reach metadata", Policy{Hosts: []string{"ca.example"}}, "ca.example", "169.254.169.254", true},
		{"empty policy", Policy{}, "h", "192.168.203.28", true},
	}
	for _, c := range cases {
		err := c.p.Check(c.host, netip.MustParseAddr(c.addr))
		if (err != nil) != c.refuse {
			t.Errorf("%s: err=%v want refuse=%v", c.name, err, c.refuse)
		}
		if err != nil && !errors.Is(err, ErrRefused) {
			t.Errorf("%s: error does not wrap ErrRefused: %v", c.name, err)
		}
	}
}

func TestLoopbackRefusedWithoutLabAllowance(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	g := &Guard{}
	_, err := g.Client(Policy{CIDRs: prefixes("0.0.0.0/0")}, Options{}).Get(srv.URL)
	if !errors.Is(err, ErrRefused) || hits != 0 {
		t.Fatalf("want refusal before any request, got err=%v hits=%d", err, hits)
	}
	resp, err := g.Client(Policy{AllowLoopback: true}, Options{}).Get(srv.URL)
	if err != nil || hits != 1 {
		t.Fatalf("lab allowance: %v hits=%d", err, hits)
	}
	resp.Body.Close()
}

func TestCrossHostRedirectRefused(t *testing.T) {
	otherHits := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHits++ }))
	defer other.Close()
	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
		case "/here":
			http.Redirect(w, r, origin.URL+"/done", http.StatusFound)
		}
	}))
	defer origin.Close()
	c := (&Guard{}).Client(Policy{AllowLoopback: true}, Options{})
	_, err := c.Get(origin.URL + "/away")
	if !errors.Is(err, ErrRefused) || otherHits != 0 {
		t.Fatalf("cross-host redirect must be refused, err=%v otherHits=%d", err, otherHits)
	}
	resp, err := c.Get(origin.URL + "/here")
	if err != nil {
		t.Fatalf("same-host redirect: %v", err)
	}
	resp.Body.Close()
}

type changingResolver struct{ answers []string }

func (r *changingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	a := netip.MustParseAddr(r.answers[0])
	if len(r.answers) > 1 {
		r.answers = r.answers[1:]
	}
	return []netip.Addr{a}, nil
}

func TestAddressIsResolvedOnceAndPinned(t *testing.T) {
	// The second answer would be a forbidden address (DNS rebinding).
	res := &changingResolver{answers: []string{"192.168.203.37", "169.254.169.254"}}
	d := (&Guard{Resolver: res}).Dialer(Policy{CIDRs: prefixes("192.168.0.0/16")})
	var dialled []string
	d.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		return nil, errors.New("not connecting in this test")
	}
	for range 3 {
		_, _ = d.DialContext(context.Background(), "tcp", "device.example:8443")
	}
	if len(dialled) != 3 {
		t.Fatalf("dials: %v", dialled)
	}
	for _, a := range dialled {
		if a != "192.168.203.37:8443" {
			t.Fatalf("address not pinned: %v", dialled)
		}
	}
}

type multiResolver []netip.Addr

func (m multiResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return m, nil
}

func TestNameWithOneForbiddenAddressIsRefused(t *testing.T) {
	r := multiResolver{netip.MustParseAddr("192.168.203.37"), netip.MustParseAddr("127.0.0.1")}
	d := (&Guard{Resolver: r}).Dialer(Policy{CIDRs: prefixes("192.168.0.0/16")})
	if _, err := d.DialContext(context.Background(), "tcp", "device.example:443"); !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestDeviceTLSRequiresPinOrChain(t *testing.T) {
	now := clock.Real().Now
	if _, err := DeviceTLS("127.0.0.1", nil, "", now); err == nil {
		t.Fatal("no pin and no roots must not yield a configuration")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	get := func(cfg *tls.Config) error {
		resp, err := (&Guard{}).Client(Policy{AllowLoopback: true}, Options{TLS: cfg, DisableKeepAlives: true}).Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	pinned, _ := DeviceTLS("127.0.0.1", []string{pki.SPKIFingerprint(srv.Certificate())}, "", now)
	if err := get(pinned); err != nil {
		t.Fatalf("pinned key must be accepted: %v", err)
	}
	wrong, _ := DeviceTLS("127.0.0.1", []string{strings.Repeat("0", 64)}, "", now)
	if err := get(wrong); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("wrong pin must be rejected: %v", err)
	}
	chained, err := DeviceTLS("127.0.0.1", nil, string(pki.EncodeCertificatesPEM(srv.Certificate())), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := get(chained); err != nil {
		t.Fatalf("supplied chain must be accepted: %v", err)
	}
	otherName, _ := DeviceTLS("other.invalid", nil, string(pki.EncodeCertificatesPEM(srv.Certificate())), now)
	if err := get(otherName); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("chain verification must check the name: %v", err)
	}
}

// Finding 5: every form of an address the guard must not reach, under the
// widest policy there is.
func TestForbiddenAddressesUnderAWidePolicy(t *testing.T) {
	wide := Policy{CIDRs: prefixes("0.0.0.0/0", "::/0")}
	wideLoopback := Policy{CIDRs: prefixes("0.0.0.0/0", "::/0"), AllowLoopback: true}
	cases := []struct {
		name, addr string
		p          Policy
		refuse     bool
	}{
		{"NAT64 of the metadata address", "64:ff9b::a9fe:a9fe", wide, true},
		{"6to4 of the metadata address", "2002:a9fe:a9fe::", wide, true},
		{"6to4 with a host part", "2002:a9fe:a9fe:1::5", wide, true},
		{"IPv4-compatible metadata address", "::a9fe:a9fe", wide, true},
		{"IPv4-compatible loopback", "::7f00:1", wide, true},
		{"NAT64 of loopback", "64:ff9b::7f00:1", wide, true},
		{"IPv4-mapped metadata", "::ffff:169.254.169.254", wide, true},
		{"shared address space low", "100.64.0.1", wide, true},
		{"shared address space high", "100.127.255.254", wide, true},
		{"just below the shared space", "100.63.255.255", wide, false},
		{"just above the shared space", "100.128.0.1", wide, false},
		{"Azure platform address", "168.63.129.16", wide, true},
		{"this network", "0.1.2.3", wide, true},
		{"this network edge", "0.255.255.255", wide, true},
		{"1.0.0.1 is an ordinary address", "1.0.0.1", wide, false},
		{"NAT64 of a public address is judged by what it embeds", "64:ff9b::808:808", wide, false},
		{"6to4 of a public address", "2002:808:808::1", wide, false},
		{"Teredo of the metadata address", "2001:0:4136:e378:8000:63bf:5601:5601", wide, true},
		{"Teredo of loopback", "2001:0:4136:e378:8000:63bf:80ff:fffe", wide, true},
		{"Teredo of a public address", "2001:0:4136:e378:8000:63bf:f7f7:f7f7", wide, false},
		{"local-use NAT64 of a public address", "64:ff9b:1::808:808", wide, true},
		{"local-use NAT64 with a /48 layout", "64:ff9b:1:808:8:0:808:0", wide, true},
		{"IPv6 loopback stays loopback", "::1", wide, true},
		{"IPv6 unspecified", "::", wide, true},
		{"IPv4-compatible loopback with the loopback allowance is loopback", "::7f00:1", wideLoopback, false},
		{"NAT64 metadata is refused even with the allowance", "64:ff9b::a9fe:a9fe", wideLoopback, true},
	}
	for _, c := range cases {
		err := c.p.Check("h", netip.MustParseAddr(c.addr))
		if (err != nil) != c.refuse {
			t.Errorf("%s (%s): err=%v want refuse=%v", c.name, c.addr, err, c.refuse)
		}
	}
}

// A CA or DNS service of a staging or production profile is public: its name
// being allowed does not make a private answer acceptable.
func TestPublicOnlyRefusesInternalAnswersEvenForAnAllowedName(t *testing.T) {
	p := Policy{Hosts: []string{"ca.example"}, PublicOnly: true}
	for _, a := range []string{"10.0.0.1", "172.16.5.5", "192.168.203.28", "127.0.0.1", "::1", "fd00::1", "100.64.0.9", "169.254.1.1", "::ffff:10.0.0.1", "64:ff9b::a00:1"} {
		if err := p.Check("ca.example", netip.MustParseAddr(a)); err == nil {
			t.Errorf("%s was allowed", a)
		}
	}
	if err := p.Check("ca.example", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Errorf("a public answer: %v", err)
	}
	// Loopback can never be re-enabled by the flag the lab uses.
	p.AllowLoopback = true
	if err := p.Check("ca.example", netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Error("loopback allowed for a public-only policy")
	}
}

// A client on a dual-stack socket has a mapped address. A person knows it as IPv4.
func TestARefusalShowsAnIPv4AddressAsIPv4(t *testing.T) {
	within, reviewed := AddressList{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}, netip.MustParseAddr("::ffff:172.20.5.9")
	other := AddressList{Prefixes: []netip.Prefix{netip.MustParsePrefix("172.20.5.0/24")}}
	for name, err := range map[string]error{
		"outside the device networks": Policy{Within: &within}.Check("app01.example.test", netip.MustParseAddr("::ffff:192.0.2.1")),
		"link-local":                  Policy{}.Check("app01.example.test", netip.MustParseAddr("::ffff:169.254.1.1")),
		"public for a lab object":     Policy{PrivateOnly: true}.Check("app01.example.test", netip.MustParseAddr("::ffff:93.184.216.34")),
		"reviewed but claimed":        Policy{Within: &within}.CheckReviewed("app01.example.test", reviewed, reviewed, &other),
	} {
		if err == nil || strings.Contains(err.Error(), "::ffff:") || !strings.Contains(err.Error(), "(1") && !strings.Contains(err.Error(), "(93.") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (Policy{Within: &within}).Check("app01.example.test", netip.MustParseAddr("2001:db8::1")); err == nil || !strings.Contains(err.Error(), "(2001:db8::1)") {
		t.Errorf("an IPv6 address: %v", err)
	}
}

// Finding 2: the environment's address list binds loopback too, and a name
// entry is exact.
func TestWithinBindsEveryAddress(t *testing.T) {
	list, err := ParseAddressList([]string{"10.20.0.0/16", "10.30.0.9"})
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Within: &list, AllowLoopback: true, PrivateOnly: true}
	cases := []struct {
		host, addr string
		refuse     bool
	}{
		{"10.20.1.1", "10.20.1.1", false},
		{"10.21.1.1", "10.21.1.1", true},
		{"10.30.0.9", "10.30.0.9", false}, // a single address entry
		{"10.30.0.10", "10.30.0.10", true},
		{"127.0.0.1", "127.0.0.1", true},       // loopback is allowed by the flag but is not listed
		{"lab-fw.example", "10.20.9.1", false}, // a name is judged by the address it resolves to
		{"lab-fw.example", "10.99.0.1", true},
	}
	for _, c := range cases {
		err := p.Check(c.host, netip.MustParseAddr(c.addr))
		if (err != nil) != c.refuse {
			t.Errorf("%s -> %s: err=%v c.refuse refuse=%v", c.host, c.addr, err, c.refuse)
		}
	}
	loopbackListed, _ := ParseAddressList([]string{"127.0.0.0/8"})
	if err := (Policy{Within: &loopbackListed, AllowLoopback: true}).Check("127.0.0.1", netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Errorf("loopback listed explicitly and allowed: %v", err)
	}
	if err := (Policy{Within: &loopbackListed}).Check("127.0.0.1", netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Error("loopback listed but not allowed by the profile")
	}
	var empty AddressList
	if err := (Policy{Within: &empty}).Check("h", netip.MustParseAddr("10.1.1.1")); err == nil {
		t.Error("an empty list allowed an address")
	}
	if _, err := ParseAddressList([]string{"not a host!"}); err == nil {
		t.Error("a malformed entry was accepted")
	}
	// Finding 4: a host name is never an entry, and the error names it.
	for _, entry := range []string{"fw.corp.example", "fw.corp.example.", "fw"} {
		_, err := ParseAddressList([]string{"10.0.0.0/8", entry})
		if err == nil || !strings.Contains(err.Error(), `"`+entry+`"`) || !strings.Contains(err.Error(), "host name") {
			t.Errorf("entry %q: %v", entry, err)
		}
	}
}
