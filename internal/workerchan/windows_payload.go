package workerchan

import (
	"bytes"
	"maps"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	iisModePayload    = "1.1.23"
	httpSysAppPayload = "1.1.40"
	// deviceEnrollmentPayload is the first release that checks the names of a
	// device against limits of its own (Adcs.ps1).
	deviceEnrollmentPayload = "1.1.42"
	// windowsRequestPayload is the first release that passes on whatever Windows
	// puts into a request for Intune (Adcs.ps1).
	windowsRequestPayload = "1.1.51"
)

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

func (h Host) supportsIISMode() bool { return h.payloadFrom(iisModePayload) }

func (h Host) supportsHTTPSysApp() bool { return h.payloadFrom(httpSysAppPayload) }

// SupportsDeviceEnrollment says whether the agent can submit requests of SCEP
// and EST devices.
func (h Host) SupportsDeviceEnrollment() bool { return h.payloadFrom(deviceEnrollmentPayload) }

// SupportsWindowsRequest says whether the agent can also submit those that
// Windows makes for Intune.
func (h Host) SupportsWindowsRequest() bool { return h.payloadFrom(windowsRequestPayload) }

// nameValue is the encoded identifier of the attribute that marks them: the
// validity period of the Intune profile.
const nameValue = "\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x0d\x02\x01"

// supportsDeviceRequest says whether the agent can submit this request.
func (h Host) supportsDeviceRequest(csr []byte) bool {
	return h.SupportsDeviceEnrollment() && (h.SupportsWindowsRequest() || !bytes.Contains(csr, []byte(nameValue)))
}

// SeparatesHeldServices says whether the agent can name one held service in an
// inventory instead of refusing all of it.
func (h Host) SeparatesHeldServices() bool { return h.payloadFrom(heldBindingsPayload) }

func (h Host) payloadFrom(first string) bool {
	version := h.WindowsPayloadVersion
	if version == "" && !h.AgentUpdateSupported {
		// Scheduled-task workers report the payload and optional digest as agent_version.
		version, _, _ = strings.Cut(h.AgentVersion, "+")
	}
	return h.Linux == nil && (version == first || updates.Newer(version, first))
}

// CheckBindingPayload checks an explicit binding mode against the last poll.
func (h Host) CheckBindingPayload(b Binding) error {
	if err := h.checkKnownKind(b); err != nil {
		return err
	}
	if !h.allowsWindowsBinding(b.Kind, b.Params) {
		return &engine.Parked{Code: "worker_role_consent_required", Reason: cause.Sentence(cause.Cause{Code: "worker_role_consent_required"}, false)}
	}
	if b.RequiresIISModePayload() && !h.supportsIISMode() {
		return &engine.Parked{Code: cause.IISPayloadRequired, Reason: cause.Sentence(cause.Cause{Code: cause.IISPayloadRequired}, false)}
	}
	return nil
}

// checkKnownKind refuses a selector that the host's agent would reject as
// malformed, for reads too.
func (h Host) checkKnownKind(b Binding) error {
	if b.Kind == HTTPSysAppBinding && !h.supportsHTTPSysApp() {
		return &engine.Parked{Code: cause.HTTPSysAppPayloadRequired, Reason: cause.Sentence(cause.Cause{Code: cause.HTTPSysAppPayloadRequired}, false)}
	}
	if target, ok := serviceTargets()[b.Kind]; ok && !h.payloadFrom(target.firstPayload()) {
		return &engine.Parked{Code: cause.ServiceTargetPayloadRequired, Reason: cause.Sentence(cause.Cause{Code: cause.ServiceTargetPayloadRequired}, false)}
	}
	return nil
}

func (h Host) checkKnownKinds(o Operation) error {
	if o.Binding != nil {
		return h.checkKnownKind(*o.Binding)
	}
	for _, b := range o.Bindings {
		if err := h.checkKnownKind(b); err != nil {
			return err
		}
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
