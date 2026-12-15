package deploy

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

var errRefusedPlace = errors.New("refused place")

// namedPlaces is an adapter that serves only a place named "dc01" and only
// with a leaf that carries that name, and records whom it was asked about.
type namedPlaces struct {
	adapters.Adapter
	targets, names int
}

func (a *namedPlaces) CheckTargetBinding(_ context.Context, _ adapters.Target, b adapters.Binding) error {
	a.targets++
	if b.Params["host"] != "dc01" {
		return errRefusedPlace
	}
	return nil
}

func (a *namedPlaces) CheckPlaceNames(b adapters.Binding, _ string, names []string) error {
	a.names++
	for _, n := range names {
		if n == b.Params["host"] {
			return nil
		}
	}
	return errRefusedPlace
}

// A job that was planned before the adapter could tell, and resumes at the
// import, is asked again before the private key leaves.
func TestImportChecksEveryPlannedPlaceFirst(t *testing.T) {
	t.Parallel()
	req := func(names ...string) adapters.Request {
		return adapters.Request{Bundle: pki.Bundle{Leaf: &x509.Certificate{DNSNames: names}}}
	}
	place := func(host string) adapters.Binding {
		return adapters.Binding{Kind: "ldaps", Params: map[string]string{"host": host}}
	}
	for _, tc := range []struct {
		name   string
		req    adapters.Request
		places []adapters.Binding
		want   error
	}{
		{"own host and name", req("dc01"), []adapters.Binding{place("dc01")}, nil},
		{"another host", req("dc02"), []adapters.Binding{place("dc02")}, errRefusedPlace},
		{"leaf without the name", req("*.corp"), []adapters.Binding{place("dc01")}, errRefusedPlace},
		{"nothing planned", req(), nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &namedPlaces{}
			if err := checkPlacesBeforeImport(t.Context(), a, adapters.Target{}, tc.req, tc.places); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(tc.places) > 0 && a.targets == 0 {
				t.Fatal("the target was not asked")
			}
		})
	}
	// An adapter without the checks is not asked anything.
	if err := checkPlacesBeforeImport(t.Context(), struct{ adapters.Adapter }{}, adapters.Target{}, req(), []adapters.Binding{place("x")}); err != nil {
		t.Fatal(err)
	}
}
