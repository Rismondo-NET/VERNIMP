// Package vernimpconsole is the target type for VERNIMP's own console. It lets
// an operator have the console serve a publicly trusted certificate that
// VERNIMP issues and renews itself.
//
// Delivery writes nothing outside the instance. Selecting a version for a host
// name records, in the server's own database, that the console presents that
// version for that name; the server's TLS listener reads the choice. The private
// key stays in the vault and is opened into the process's memory when the
// listener needs it. A binding is one name of allowed_hosts. A name without a
// selection is served by the internal CA's certificate.
package vernimpconsole

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	// Type is the adapter type of a consumer for this server's console.
	Type = "vernimp_console"
	// KindName is the one binding kind: a host name the console serves.
	KindName = "console_name"
	// ParamName is that host name.
	ParamName = "name"
	// InternalCA is what a binding shows as selected while the console presents
	// the internal CA's certificate for its name.
	InternalCA = "internal-ca"
)

// Cause codes of this adapter.
const (
	CodeNameInvalid   = "console_name_invalid"
	CodeNameNotServed = "console_name_not_served"
	CodeNameMismatch  = "console_certificate_name_mismatch"
	CodeNotHeld       = "console_version_not_held"
)

// Selection is what the console presents for one name.
type Selection struct {
	// Fingerprint is the leaf fingerprint of the selected version; empty while
	// the console presents the certificate of the internal CA.
	Fingerprint string
	// NotAfter is the end of validity of what is presented.
	NotAfter time.Time
}

// Host is the server's own handle, supplied by the delivery as Target.External.
type Host interface {
	// Serves reports whether name is one of the console's allowed host names.
	Serves(name string) bool
	// Held reports whether VERNIMP holds the version with this leaf
	// fingerprint together with a key that belongs to it.
	Held(ctx context.Context, fingerprint string) (bool, error)
	// Selected reads what the console presents for name.
	Selected(ctx context.Context, name string) (fingerprint string, notAfter time.Time, err error)
	// Select makes the console present the version for name, or the internal
	// CA's certificate when fingerprint is empty. It takes effect for the next
	// connection.
	Select(ctx context.Context, name, fingerprint string) error
}

// Adapter is the console target.
type Adapter struct{}

// New returns the adapter.
func New() *Adapter { return &Adapter{} }

var _ adapters.Adapter = (*Adapter)(nil)

// Manifest implements adapters.Adapter.
func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Type: Type, DisplayName: "VERNIMP console",
		BindingKinds: []adapters.BindingKind{{Kind: KindName, Params: []string{ParamName},
			Description: "A name of this console, served with the certificate"}},
		// The key stays inside this server, but it is the key that terminates TLS
		// for the console, so pairing is decided like any other key-receiving target.
		// It replaces the console's own certificate: default tenant only.
		Capabilities: adapters.Capabilities{ReceivesPrivateKey: true, CanRollback: true, InProcess: true, ChangesPlatform: true},
	}
}

func problem(kind remote.Kind, code, msg string, evidence map[string]any) error {
	return cause.With(remote.Errorf(kind, "%s", msg), code, evidence)
}

func host(t adapters.Target) (Host, error) {
	if h, ok := t.External.(Host); ok && h != nil {
		return h, nil
	}
	return nil, remote.Errorf(remote.Terminal, "the console handle of this server is not available")
}

func nameOf(b adapters.Binding) (string, error) {
	if b.Kind != KindName || len(b.Params) != 1 {
		return "", problem(remote.Terminal, CodeNameInvalid, "The binding is one host name of the console.", nil)
	}
	name := b.Params[ParamName]
	if _, err := netip.ParseAddr(name); err == nil || name != strings.ToLower(name) || !internalca.ValidDNSName(name) {
		return "", problem(remote.Terminal, CodeNameInvalid, "The name has to be a plain, lower-case host name; IP addresses and wildcards are not names a client sends in its handshake.", nil)
	}
	return name, nil
}

// CheckBinding implements adapters.Adapter.
func (*Adapter) CheckBinding(b adapters.Binding) error {
	_, err := nameOf(b)
	return err
}

// ConsoleName implements adapters.ConsoleBinding.
func (*Adapter) ConsoleName(b adapters.Binding) (string, error) {
	return nameOf(b)
}

// Identity implements adapters.Adapter: the target is this server, whatever it
// is called.
func (*Adapter) Identity(_ context.Context, t adapters.Target) (string, error) {
	if _, err := host(t); err != nil {
		return "", err
	}
	return "console", nil
}

// Inventory implements adapters.Adapter. The target holds no certificate
// objects of its own.
func (*Adapter) Inventory(_ context.Context, t adapters.Target) (adapters.Inventory, error) {
	if _, err := host(t); err != nil {
		return adapters.Inventory{}, err
	}
	return adapters.Inventory{Bindings: map[string][]string{}}, nil
}

// selected reads what the console presents for name.
func selected(ctx context.Context, h Host, name string) (Selection, error) {
	fp, end, err := h.Selected(ctx, name)
	return Selection{Fingerprint: fp, NotAfter: end}, err
}

func shown(s Selection) string {
	if s.Fingerprint == "" {
		return InternalCA
	}
	return s.Fingerprint
}

// Plan implements adapters.Adapter.
func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	h, err := host(t)
	if err != nil {
		return adapters.Plan{}, err
	}
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	held, err := h.Held(ctx, name)
	if err != nil {
		return adapters.Plan{}, remote.New(remote.Retryable, "read the held versions", err)
	}
	out := adapters.Plan{ObjectName: name, ObjectExists: held}
	for _, b := range bindings {
		n, err := nameOf(b)
		if err != nil {
			return adapters.Plan{}, err
		}
		if !h.Serves(n) {
			return adapters.Plan{}, problem(remote.Terminal, CodeNameNotServed, "The console does not answer to this name: it is not one of the allowed names under Settings > Server settings.", map[string]any{"binding": b.Key()})
		}
		if err := r.Bundle.Leaf.VerifyHostname(n); err != nil {
			return adapters.Plan{}, problem(remote.Terminal, CodeNameMismatch, "The certificate does not cover this host name.", map[string]any{"binding": b.Key(), "name": n})
		}
		sel, err := selected(ctx, h, n)
		if err != nil {
			return adapters.Plan{}, remote.New(remote.Retryable, "read the console selection", err)
		}
		place := adapters.Place{Key: b.Key(), Current: []string{shown(sel)}, Replaces: shown(sel), ReplacesFingerprint: sel.Fingerprint, ReplacesNotAfter: sel.NotAfter}
		if place.Replaces != name {
			out.Changes = append(out.Changes, fmt.Sprintf("Serve the certificate for %s (now: %s)", n, place.Replaces))
		}
		out.Places = append(out.Places, place)
	}
	return out, nil
}

// Stage implements adapters.Adapter: the object is the version, by its leaf
// fingerprint.
func (*Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", problem(remote.Terminal, "console_leaf_invalid", "The intended leaf is missing or does not match its version fingerprint.", nil)
	}
	return r.Fingerprint, nil
}

// Import implements adapters.Adapter. The version and its key are already in
// this server's database and vault; there is nothing to copy, only to check.
func (*Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, object string) error {
	h, err := host(t)
	if err != nil {
		return err
	}
	if held, err := h.Held(ctx, object); err != nil {
		return remote.New(remote.Retryable, "read the held versions", err)
	} else if !held {
		return problem(remote.Terminal, CodeNotHeld, "This server does not hold the version, or its key does not belong to it.", nil)
	}
	return nil
}

// ChainPresent implements adapters.Adapter: the chain is served from the version.
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return true, nil
}

// ImportChain implements adapters.Adapter.
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error { return nil }

// Bind implements adapters.Adapter.
func (*Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	return selectName(ctx, t, b, c.From, c.To)
}

// selectName replaces from by to at one name. Something else being selected
// there now means someone changed it since the plan; that is left as it is.
func selectName(ctx context.Context, t adapters.Target, b adapters.Binding, from, to string) error {
	h, err := host(t)
	if err != nil {
		return err
	}
	name, err := nameOf(b)
	if err != nil {
		return err
	}
	cur, err := selected(ctx, h, name)
	if err != nil {
		return remote.New(remote.Retryable, "read the console selection", err)
	}
	if shown(cur) == to {
		return nil
	}
	if shown(cur) != from {
		return remote.Errorf(remote.Conflict, "%s is served with another certificate than the one the plan replaced; it is left as it is", name)
	}
	fingerprint := to
	if to == InternalCA {
		fingerprint = ""
	}
	if fingerprint != "" {
		if held, err := h.Held(ctx, fingerprint); err != nil {
			return remote.New(remote.Retryable, "read the held versions", err)
		} else if !held {
			return problem(remote.Terminal, CodeNotHeld, "This server does not hold the version, or its key does not belong to it.", nil)
		}
	}
	if err := h.Select(ctx, name, fingerprint); err != nil {
		return remote.New(remote.Retryable, "record the console selection", err)
	}
	return nil
}

// ReadBack implements adapters.Adapter.
func (*Adapter) ReadBack(ctx context.Context, t adapters.Target, object string, bindings []adapters.Binding) (adapters.State, error) {
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}}
	h, err := host(t)
	if err != nil {
		return st, err
	}
	if object != "" {
		held, err := h.Held(ctx, object)
		if err != nil {
			return st, remote.New(remote.Retryable, "read the held versions", err)
		}
		if held {
			st.ObjectExists, st.ObjectFingerprint = true, object
		}
	}
	for _, b := range bindings {
		name, err := nameOf(b)
		if err != nil {
			return st, err
		}
		sel, err := selected(ctx, h, name)
		if err != nil {
			return st, remote.New(remote.Retryable, "read the console selection", err)
		}
		st.Bindings[b.Key()] = []string{shown(sel)}
		if sel.Fingerprint != "" {
			st.Fingerprints[b.Key()] = sel.Fingerprint
		}
	}
	return st, nil
}

// Rollback implements adapters.Adapter.
func (*Adapter) Rollback(ctx context.Context, t adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		if c, ok := previous[b.Key()]; ok {
			if err := selectName(ctx, t, b, c.From, c.To); err != nil {
				return err
			}
		}
	}
	return nil
}
