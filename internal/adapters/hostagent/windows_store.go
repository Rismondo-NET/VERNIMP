package hostagent

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The Windows certificate store place is LocalMachine\My with the private key.
// import_pfx is its delivery and no service is changed. Nothing about it is
// sent to the host as a binding: Windows agents know only service selections,
// and the wire refuses this kind. The fingerprint inventory without selectors
// reads it back, and the agent reports the leaf there only when it imported it
// itself and its private key still matches (Test-WorkerManagedLeaf).

func storePlace(b adapters.Binding) bool { return workerchan.StorePlace(b.Kind) }

func storeKind() adapters.BindingKind {
	return adapters.BindingKind{Kind: workerchan.WindowsStoreBinding,
		Description:  "Windows certificate store LocalMachine\\My with the private key, without changing service settings (Windows Server 2019, build 17763, or later)",
		ReadBackOnly: true, CertificateStore: true}
}

func checkStorePlace(b adapters.Binding) error {
	if len(b.Params) != 0 {
		return remote.Errorf(remote.Terminal, "the Windows certificate store takes no parameters")
	}
	return nil
}

// wireSelections are the bindings a worker operation may name.
func wireSelections(bindings []adapters.Binding) []workerchan.Binding {
	var out []workerchan.Binding
	for _, b := range bindings {
		if !storePlace(b) {
			out = append(out, selection(b))
		}
	}
	return out
}

// managedLeaf reads whether the agent reports the leaf as its own import with
// a matching private key.
func managedLeaf(ctx context.Context, t adapters.Target, fp string) (bool, error) {
	if fp == "" {
		return false, remote.Errorf(remote.Terminal, "the certificate store read needs the leaf fingerprint")
	}
	inv, err := readInventory(ctx, t, fp, nil)
	if err != nil {
		return false, err
	}
	for _, obj := range inv.Objects {
		if obj.Fingerprint == fp {
			return true, nil
		}
	}
	return false, nil
}

// confirmStored writes nothing. A store place is complete once the import is
// read back; the bind step asks again and reports what the host says.
func confirmStored(ctx context.Context, t adapters.Target, fp string) error {
	present, err := managedLeaf(ctx, t, fp)
	if err != nil || present {
		return err
	}
	return remote.Errorf(remote.Retryable, "the agent does not report the certificate with its private key in LocalMachine\\My; nothing was changed")
}

func storeRollbackRefused() error {
	return remote.Errorf(remote.Terminal, "the Windows certificate store keeps the previous certificate and VERNIMP removes none, so there is nothing to restore")
}
