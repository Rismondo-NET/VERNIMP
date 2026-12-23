package hostagent

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// settledSelection says whether a refused read of the LDAPS selection is one
// the same read gives again until a person changes the domain controller (the
// NTDS Personal store is empty or holds more than one certificate, it
// disagrees with what port 636 serves, or an unfinished first setup is
// recorded): workerchan.SettledReadReason decides that, for every caller
// alike. The work parks on the first such answer instead of spending its
// retries. The same holds for an AD FS farm that the agent cannot change as it is.
//
// binding_ldaps_dc_unavailable is the one exception: the agent gives it for a
// stopped NTDS service as well as for a name that is not this controller. The
// server has already compared the name with the enrolled host before it asked
// (CheckPlaceNames), so what remains is most likely a service that is stopped
// for now; it keeps the bounded retry and parks with its cause only when that
// is spent. A failed probe of port 636 or a store that could not be opened
// can pass on their own too. An empty store is not taken to mean that LDAPS is
// off: the agent probes port 636 before it looks at the store.
func settledSelection(code string) bool {
	return code != ldapsDCUnavailable && workerchan.SettledReadReason(code)
}

const ldapsDCUnavailable = "binding_ldaps_dc_unavailable"

// hostReadReport is the cause the worker channel attached to a failed read
// report, if err carries one: the code is the reason the agent sent.
func hostReadReport(err error) (cause.Cause, bool) {
	var parked *engine.Parked
	var coded *cause.Coded
	if err == nil || errors.As(err, &parked) || !errors.As(err, &coded) {
		return cause.Cause{}, false
	}
	why := coded.Cause()
	if reason, _ := why.Evidence["hostReason"].(string); reason == "" || reason != why.Code {
		return cause.Cause{}, false
	}
	return why, true
}

// settledRead parks a read the host refused for a reason a repeat cannot
// change. Every other error is returned as it is.
func settledRead(err error, bindings []adapters.Binding) error {
	why, ok := hostReadReport(err)
	if !ok || !settledSelection(why.Code) {
		return err
	}
	evidence := maps.Clone(why.Evidence)
	if key := onlyLDAPSKey(bindings); key != "" {
		evidence["binding"] = key
	}
	return &engine.Parked{Code: why.Code, Evidence: evidence, Reason: cause.Sentence(cause.Cause{Code: why.Code, Evidence: evidence}, false)}
}

func onlyLDAPSKey(bindings []adapters.Binding) string {
	var key string
	for _, b := range bindings {
		if b.Kind != workerchan.LDAPSBinding {
			continue
		}
		if key != "" {
			return ""
		}
		key = b.Key()
	}
	return key
}

func ldapsPlaces(bindings []adapters.Binding) []adapters.Binding {
	return slices.DeleteFunc(slices.Clone(bindings), func(b adapters.Binding) bool { return b.Kind != workerchan.LDAPSBinding })
}

// CheckLiveSelections reads the LDAPS selections again right before the import
// that gives the host the private key. The plan of a job that resumes later,
// or one planned by an earlier release, may no longer describe the domain
// controller: its NTDS store may have emptied, or another certificate may be
// served now. Importing into LocalMachine\My is itself a change for a
// controller that picks its certificate from there, so the import waits for a
// fresh, eligible selection. It writes nothing, and asks nothing when the
// delivery has no LDAPS place (a store-only delivery is unchanged).
//
// planned holds what the plan recorded for each binding, by key.
func (*Adapter) CheckLiveSelections(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding, planned []adapters.Place) error {
	wanted := ldapsPlaces(bindings)
	if len(wanted) == 0 {
		return nil
	}
	inv, err := readInventory(ctx, t, req.Fingerprint, wanted)
	if err != nil {
		why, reported := hostReadReport(err)
		if !reported {
			return err
		}
		if settledSelection(why.Code) {
			return settledRead(err, wanted)
		}
		// The host answered a read: nothing was written, so the import step
		// tries again later without reconciling an unknown write.
		return cause.With(remote.Errorf(remote.Retryable, "the worker could not read the LDAPS selection before the import"), why.Code, why.Evidence)
	}
	byKey := make(map[string]adapters.Place, len(planned))
	for _, p := range planned {
		byKey[p.Key] = p
	}
	for _, b := range wanted {
		key := b.Key()
		served := inv.Bindings[key]
		if len(served) != 1 {
			return remote.Errorf(remote.Terminal, "the worker did not report the requested selection")
		}
		plan := byKey[key]
		if served[0] == req.Fingerprint || (plan.ReplacesFingerprint != "" && served[0] == plan.ReplacesFingerprint) {
			continue
		}
		evidence := map[string]any{"binding": key, "planned": plan.ReplacesFingerprint, "served": served[0]}
		why := cause.Cause{Code: cause.AgentBindingPreviousMismatch, Evidence: evidence}
		return &engine.Parked{Code: why.Code, Evidence: evidence, Reason: cause.Sentence(why, false)}
	}
	return nil
}
