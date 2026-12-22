package authz

import (
	"slices"
	"sync"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// DeviceLists is immutable once published. Reserved includes inactive grants
// so worker adoption cannot turn a removed production IP into a test address.
type DeviceLists struct {
	Addresses map[string]*netguard.AddressList
	Reserved  netguard.AddressList
}

type DeviceNetworks struct {
	mu      sync.RWMutex
	current DeviceLists
}

func (n *DeviceNetworks) Snapshot() DeviceLists {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.current
}

// Publishing locks only across the database commit, after the immediate
// transaction and its checks. No reader keeps this lock during I/O.
func (n *DeviceNetworks) Publishing(next DeviceLists) func(bool) {
	n.mu.Lock()
	// In-flight checks pin a list by identity. Publishing a change for a
	// different environment must not invalidate an unchanged list.
	for env, fresh := range next.Addresses {
		old := n.current.Addresses[env]
		if old != nil && fresh != nil && slices.Equal(old.Prefixes, fresh.Prefixes) && slices.Equal(old.Direct, fresh.Direct) {
			next.Addresses[env] = old
		}
	}
	return func(committed bool) {
		if committed {
			n.current = next
		}
		n.mu.Unlock()
	}
}
