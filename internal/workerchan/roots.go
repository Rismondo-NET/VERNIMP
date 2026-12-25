package workerchan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The server certificates live in memory only.
const (
	agentLeafValidity = 90 * 24 * time.Hour
	agentLeafRenew    = 30 * 24 * time.Hour
)

// AgentRoots answers for the server names of all agent roots. The published
// map is replaced and never changed, so a handshake takes no lock.
type AgentRoots struct {
	DB    *store.DB
	CA    *internalca.Authority
	Clock clock.Clock

	refresh   sync.Mutex
	published atomic.Pointer[map[string]*agentRoot]
}

type agentRoot struct {
	tenant string
	root   *internalca.AgentRoot
	leaf   *tls.Certificate
}

// Certificate is the server certificate for a server name, or nil when the name
// belongs to no agent root. The caller must answer nil exactly as it answers a
// connection without a name.
func (r *AgentRoots) Certificate(name string) *tls.Certificate {
	if a := r.find(name); a != nil {
		return a.leaf
	}
	return nil
}

// Tenant says whose agent root the server name asks for, or "".
func (r *AgentRoots) Tenant(name string) string {
	if a := r.find(name); a != nil {
		return a.tenant
	}
	return ""
}

// TenantOf says whose agent root has a SHA-256 that starts like this, or "" if
// none has it or more than one.
func (r *AgentRoots) TenantOf(fingerprint string) string {
	if r == nil || fingerprint == "" {
		return ""
	}
	found := ""
	if names := r.published.Load(); names != nil {
		for _, a := range *names {
			if !strings.HasPrefix(a.root.Fingerprint(), fingerprint) {
				continue
			}
			if found != "" {
				return ""
			}
			found = a.tenant
		}
	}
	return found
}

// root is the agent root of a tenant, or nil.
func (r *AgentRoots) root(tenant string) *internalca.AgentRoot {
	if r == nil || tenant == "" {
		return nil
	}
	if names := r.published.Load(); names != nil {
		for _, a := range *names {
			if a.tenant == tenant {
				return a.root
			}
		}
	}
	return nil
}

func (r *AgentRoots) find(name string) *agentRoot {
	if r == nil || name == "" {
		return nil
	}
	names := r.published.Load()
	if names == nil {
		return nil
	}
	return (*names)[name]
}

// Refresh publishes the names of every tenant that is not deleted, suspended
// ones included: whether a tenant serves is decided for each request, and an
// agent should learn that from an answer and not from a certificate it does not
// know. Entries that are still good are kept, so this is cheap to repeat. A
// tenant whose root cannot be made keeps its entry and holds up no other.
func (r *AgentRoots) Refresh(ctx context.Context) error {
	r.refresh.Lock()
	defer r.refresh.Unlock()
	tenants, err := store.ListTenants(ctx, r.DB.SQL())
	if err != nil {
		return err
	}
	current := map[string]*agentRoot{}
	if names := r.published.Load(); names != nil {
		for _, a := range *names {
			current[a.tenant] = a
		}
	}
	now := r.Clock.Now()
	var ca *internalca.CA
	var failed error
	next := map[string]*agentRoot{}
	for _, t := range tenants {
		if t.State == "deleted" {
			continue
		}
		a := current[t.ID]
		if a == nil || now.Before(a.leaf.Leaf.NotBefore) || !now.Before(a.leaf.Leaf.NotAfter.Add(-agentLeafRenew)) {
			if ca == nil {
				if ca, err = r.CA.Load(ctx); err != nil {
					return err
				}
			}
			renewed, err := newAgentRoot(ca, t, now)
			if err != nil {
				failed = errors.Join(failed, err)
			} else {
				a = renewed
			}
		}
		if a != nil {
			next[a.root.Name] = a
		}
	}
	r.published.Store(&next)
	return failed
}

func newAgentRoot(ca *internalca.CA, t store.Tenant, now time.Time) (*agentRoot, error) {
	root, err := ca.AgentRoot(t)
	if err != nil {
		return nil, err
	}
	issued, err := root.IssueServer([]string{root.Name}, now, agentLeafValidity)
	if err != nil {
		return nil, err
	}
	defer issued.Key.Zero()
	pair, err := tls.X509KeyPair(issued.CertPEM, issued.Key.Reveal())
	if err != nil {
		return nil, errors.New("the server certificate of an agent root cannot be used")
	}
	if pair.Leaf == nil {
		if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &agentRoot{tenant: t.ID, root: root, leaf: &pair}, nil
}
