// Package builtin wires the adapter implementations shipped with VERNIMP.
package builtin

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type persistentFactory = func(*store.DB) adapters.Adapter

type factories struct {
	plain      func() adapters.Adapter
	persistent persistentFactory
}

var byType = map[string]factories{}

func add(kind string, factory factories) {
	if _, exists := byType[kind]; exists {
		panic(fmt.Sprintf("builtin: duplicate adapter type %q", kind))
	}
	byType[kind] = factory
}

// A plain constructor only allocates state. Read its manifest to use the type
// declared by the adapter itself as the registration key.
func register[A adapters.Adapter](newAdapter func() A) {
	add(newAdapter().Manifest().Type, factories{
		plain: func() adapters.Adapter { return newAdapter() },
	})
}

func registerPersistent(kind string, newAdapter persistentFactory) {
	add(kind, factories{persistent: func(db *store.DB) adapters.Adapter {
		a := newAdapter(db)
		if got := a.Manifest().Type; got != kind {
			panic(fmt.Sprintf("builtin: registered adapter %q reports type %q", kind, got))
		}
		return a
	}})
}

// Registry returns a fresh registry of the adapters that can be built before
// the store is opened.
func Registry() *adapters.Registry {
	var list []adapters.Adapter
	for _, kind := range slices.Sorted(maps.Keys(byType)) {
		if factory := byType[kind].plain; factory != nil {
			list = append(list, factory())
		}
	}
	return adapters.NewRegistry(list...)
}

// Persistent returns the remaining constructors in adapter type order.
func Persistent() []persistentFactory {
	var list []persistentFactory
	for _, kind := range slices.Sorted(maps.Keys(byType)) {
		if factory := byType[kind].persistent; factory != nil {
			list = append(list, factory)
		}
	}
	return list
}
