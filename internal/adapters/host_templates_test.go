package adapters

import (
	"slices"
	"testing"
)

type templateAdapter struct {
	Adapter
	templates []HostTemplate
}

func (a templateAdapter) Manifest() Manifest {
	return Manifest{Type: "template-test", Connection: &Connection{OutboundHostTemplates: a.templates}}
}

func TestRegistryRefusesInvalidHostTemplates(t *testing.T) {
	for _, register := range []struct {
		name string
		add  func(Adapter)
	}{
		{"initial", func(a Adapter) { NewRegistry(a) }},
		{"additional", func(a Adapter) { NewRegistry().With(a) }},
	} {
		t.Run(register.name, func(t *testing.T) {
			for _, bad := range []string{"", ".com", ".co.uk", ".github.io", "example.org", ".bad_name.example", ".127.0.0.1"} {
				t.Run(bad, func(t *testing.T) {
					defer func() {
						if recover() == nil {
							t.Fatalf("registered a host template with unsafe suffix %q", bad)
						}
					}()
					register.add(templateAdapter{templates: []HostTemplate{{ConfigKey: "name", Suffix: bad}}})
				})
			}
		})
	}
}

func TestRegistryAcceptsQualifiedCloudHostTemplates(t *testing.T) {
	a := templateAdapter{templates: []HostTemplate{
		{ConfigKey: "vault", Suffix: ".vault.azure.net"},
		{Prefix: "acm.", ConfigKey: "region", Suffix: ".amazonaws.com"},
	}}
	reg := NewRegistry(a)
	registered, err := reg.Get("template-test")
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := registered.Manifest().Connection.Hosts(map[string]string{"vault": "example", "region": "us-east-1"})
	want := []string{"example.vault.azure.net", "acm.us-east-1.amazonaws.com"}
	if err != nil || !slices.Equal(hosts, want) {
		t.Fatalf("resolved hosts %v, want %v (%v)", hosts, want, err)
	}
}
