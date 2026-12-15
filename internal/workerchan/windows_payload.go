package workerchan

import (
	"maps"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const iisModePayload = "1.1.23"

// RequiresIISModePayload reports whether the operator chose an explicit IIS mode.
func (b Binding) RequiresIISModePayload() bool {
	mode := b.Params[IISSSLModeOption]
	return b.Kind == "iis" && (mode == IISSSLModeIP || mode == IISSSLModeSNI)
}

func (b Binding) withoutIISMode() Binding {
	if _, ok := b.Params[IISSSLModeOption]; b.Kind == "iis" && ok {
		b.Params = maps.Clone(b.Params)
		delete(b.Params, IISSSLModeOption)
	}
	return b
}

func (h Host) supportsIISMode() bool {
	version := h.WindowsPayloadVersion
	if version == "" && !h.AgentUpdateSupported {
		// Scheduled-task workers report the payload and optional digest as agent_version.
		version, _, _ = strings.Cut(h.AgentVersion, "+")
	}
	return h.Linux == nil && (version == iisModePayload || updates.Newer(version, iisModePayload))
}

// CheckBindingPayload checks an explicit binding mode against the last poll.
func (h Host) CheckBindingPayload(b Binding) error {
	if !h.allowsWindowsBinding(b.Kind, b.Params) {
		return &engine.Parked{Code: "worker_role_consent_required", Reason: cause.Sentence(cause.Cause{Code: "worker_role_consent_required"}, false)}
	}
	if b.RequiresIISModePayload() && !h.supportsIISMode() {
		return &engine.Parked{Code: cause.IISPayloadRequired, Reason: cause.Sentence(cause.Cause{Code: cause.IISPayloadRequired}, false)}
	}
	return nil
}

func (h Host) compatibleRead(o Operation) Operation {
	if h.supportsIISMode() {
		return o
	}
	if o.Kind == ReadBinding {
		binding := o.Binding.withoutIISMode()
		o.Binding = &binding
	}
	if o.Kind == Inventory && len(o.Bindings) != 0 {
		o.Bindings = slices.Clone(o.Bindings)
		for i := range o.Bindings {
			o.Bindings[i] = o.Bindings[i].withoutIISMode()
		}
	}
	return o
}
