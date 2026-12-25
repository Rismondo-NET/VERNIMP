package netguard

import (
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"testing"
)

const routingTable = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 192.0.2.0/24 2 0 2
        |-- 192.0.2.0
           /24 link UNICAST
        |-- 192.0.2.4
           /32 host LOCAL
        |-- 192.0.2.9
           /32 universe UNICAST
        |-- 192.0.2.255
           /32 link BROADCAST
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 127.0.0.0
        /8 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 192.0.2.4
        /32 host LOCAL
Id 100:
     |-- 198.51.100.7
        /31 link UNICAST
        /32 host LOCAL
`

const inet6Table = "20010db8000000000000000000000004 02 40 00 80     eth0\n00000000000000000000000000000001 01 80 10 80       lo\n"

func tables(v4, v6 string, v6Err error) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		switch name {
		case "/proc/self/net/fib_trie":
			return []byte(v4), nil
		case "/proc/self/net/if_inet6":
			return []byte(v6), v6Err
		}
		return nil, errors.New("unexpected file " + name)
	}
}

func TestKernelAddresses(t *testing.T) {
	v4 := []string{"192.0.2.4", "127.0.0.1", "198.51.100.7"}
	for name, tc := range map[string]struct {
		read func(string) ([]byte, error)
		want []string
	}{
		"both families": {tables(routingTable, inet6Table, nil), append(slices.Clone(v4), "2001:db8::4", "::1")},
		"no IPv6":       {tables(routingTable, "", fs.ErrNotExist), v4},
	} {
		got, err := kernelAddresses(tc.read)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := make([]netip.Addr, len(tc.want))
		for i, a := range tc.want {
			want[i] = netip.MustParseAddr(a)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

// A list that cannot be read in full must not look like a short one: a tenant
// would reach the server at the address that is missing.
func TestKernelAddressesFailClosed(t *testing.T) {
	for name, read := range map[string]func(string) ([]byte, error){
		"no IPv4 table":          func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		"empty IPv4 table":       tables("", inet6Table, nil),
		"unknown IPv4 format":    tables("|-- one\n/32 host LOCAL\n", inet6Table, nil),
		"route without address":  tables("/32 host LOCAL\n", inet6Table, nil),
		"unreadable IPv6 table":  tables(routingTable, "", fs.ErrPermission),
		"unknown IPv6 format":    tables(routingTable, "eth0 fe80::1\n", nil),
		"incomplete IPv6 format": tables(routingTable, "2001 02 40 00 80 eth0\n", nil),
	} {
		if got, err := kernelAddresses(read); err == nil {
			t.Errorf("%s: got %v without an error", name, got)
		}
	}
}

// The system's own interface list is the comparison. On Linux it needs a
// netlink socket, which a test has and the service does not. A local route added
// by hand is this server too, although no interface has its address.
func TestOwnAddressesIncludeTheInterfaces(t *testing.T) {
	got, err := OwnAddresses()
	if err != nil {
		t.Fatal(err)
	}
	want, err := interfaceAddresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range want {
		if !slices.Contains(got, a) {
			t.Errorf("%s is missing in %v", a, got)
		}
	}
}
