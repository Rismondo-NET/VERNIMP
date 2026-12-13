package authz

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestPrivateACMEDirectory(t *testing.T) {
	const directory = "https://ca.example.test:8443/acme/team/directory"
	const address = "10.227.45.17"
	var e Environments
	e.LabDevices, _ = netguard.ParseAddressList([]string{"10.201.0.0/16"})
	e.StagingDevices, _ = netguard.ParseAddressList([]string{"fd33::/32"})
	e.StagingDirectories = []string{"https://staging.example.test/directory"}
	for _, tc := range [][2]string{
		{"http://ca.example.test/directory", address}, {"https://user@ca.example.test/d", address},
		{"https://ca.example.test/d?token=redacted", address}, {"https://ca.example.test/d#f", address},
		{"https://ca.example.test:65536/d", address}, {"https://10.227.45.18/d", address},
		{"https://staging.example.test:443/directory/", address},
		{directory, ""}, {directory, "10.0.0.0/8"}, {directory, "127.0.0.1"}, {directory, "192.0.2.1"},
		{directory, "::1"}, {directory, "fd00:ec2::254"}, {directory, "fd33::10"}, {directory, "10.201.1.1"},
	} {
		e.PrivateACMEDirectories = map[string]string{tc[0]: tc[1]}
		if _, err := e.Validated(); err == nil {
			t.Fatalf("accepted %q at %q", tc[0], tc[1])
		}
	}
	e.PrivateACMEDirectories = map[string]string{directory: address}
	if _, err := e.Validated(); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.PrivateACMEPolicy(directory + "/"); ok {
		t.Fatal("different directory inherited private access")
	}
	p, ok := e.PrivateACMEPolicy(directory)
	if !ok || p.Check("ca.example.test", netip.MustParseAddr(address)) != nil {
		t.Fatal("approved host and IP rejected")
	}
	for _, pair := range [][2]string{{"other.example.test", address}, {"ca.example.test", "10.227.45.18"}, {"ca.example.test", "64:ff9b::ae3:2d11"}} {
		if err := p.Check(pair[0], netip.MustParseAddr(pair[1])); !errors.Is(err, netguard.ErrRefused) {
			t.Fatalf("accepted %v", pair)
		}
	}
	const literal = "https://10.227.45.17/dir"
	e.PrivateACMEDirectories = map[string]string{literal: address}
	if got, err := e.ClassifyCA(t.Context(), &netguard.Guard{}, literal); err != nil || got != store.EnvProduction {
		t.Fatalf("wrong classification: %v %v", got, err)
	}
	if err := e.CheckCA(t.Context(), &netguard.Guard{}, store.EnvLab, literal); !errors.Is(err, ErrEnvironment) {
		t.Fatal("lab label accepted")
	}
}
