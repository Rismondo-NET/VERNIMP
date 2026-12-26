package netguard

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
)

// procNet belongs to the process itself. A service with ProcSubset=pid has no
// /proc/net.
const procNet = "/proc/self/net/"

// OwnAddresses returns the addresses of this server. The service unit allows no
// netlink socket, which net.InterfaceAddrs needs on Linux. There the kernel's
// tables are read instead. An empty list is an error: a server has at least its
// loopback address.
func OwnAddresses() ([]netip.Addr, error) {
	read := interfaceAddresses
	if runtime.GOOS == "linux" {
		read = func() ([]netip.Addr, error) { return kernelAddresses(os.ReadFile) }
	}
	out, err := read()
	if err == nil && len(out) == 0 {
		err = errors.New("no address found")
	}
	if err != nil {
		return nil, fmt.Errorf("read the addresses of this server: %w", err)
	}
	return out, nil
}

func interfaceAddresses() ([]netip.Addr, error) {
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, item := range local {
		n, ok := item.(*net.IPNet)
		if !ok {
			return nil, fmt.Errorf("unexpected address type %T", item)
		}
		a, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			return nil, errors.New("unreadable address")
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// kernelAddresses reads the IPv4 addresses the kernel delivers locally and the
// IPv6 addresses of all interfaces.
func kernelAddresses(read func(string) ([]byte, error)) ([]netip.Addr, error) {
	v4, err := read(procNet + "fib_trie")
	if err != nil {
		return nil, err
	}
	out, err := localRoutes(string(v4))
	if err != nil {
		return nil, err
	}
	v6, err := read(procNet + "if_inet6")
	if errors.Is(err, os.ErrNotExist) {
		return out, nil // the kernel runs without IPv6
	}
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(v6)) {
		field, _, _ := strings.Cut(line, " ")
		b, err := hex.DecodeString(field)
		if err != nil || len(b) != 16 {
			return nil, errors.New("unreadable IPv6 address list")
		}
		out = append(out, netip.AddrFrom16([16]byte(b)).Unmap())
	}
	return out, nil
}

// localRoutes finds the single addresses with a local route. In fib_trie an
// address stands on a line "|-- 192.0.2.4", followed by its routes, one per
// line, such as "/32 host LOCAL". Every routing table is listed, so an address
// can occur more than once. A table without any local address counts as
// unreadable: the loopback address is always there.
func localRoutes(table string) ([]netip.Addr, error) {
	var out []netip.Addr
	var leaf netip.Addr
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		switch {
		case len(f) == 2 && f[0] == "|--":
			a, err := netip.ParseAddr(f[1])
			if err != nil {
				return nil, errors.New("unreadable IPv4 routing table")
			}
			leaf = a
		case len(f) >= 3 && f[0] == "/32" && f[2] == "LOCAL":
			if !leaf.IsValid() {
				return nil, errors.New("unreadable IPv4 routing table")
			}
			if !slices.Contains(out, leaf) {
				out = append(out, leaf)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the IPv4 routing table holds no local address")
	}
	return out, nil
}
