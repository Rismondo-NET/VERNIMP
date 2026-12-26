package workerchan

import (
	"crypto/x509"
	"encoding/asn1"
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

// DeviceRequestAttribute preserves values that crypto/x509 skips when it
// cannot represent a device's attribute in CertificateRequest.Attributes.
type DeviceRequestAttribute struct {
	ID     asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// DeviceRequestAttributes reads the top-level attributes for both the profile
// check and the choice of Windows agent.
func DeviceRequestAttributes(csr *x509.CertificateRequest) ([]DeviceRequestAttribute, bool) {
	var body struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []DeviceRequestAttribute `asn1:"tag:0"`
	}
	rest, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &body)
	return body.Attributes, err == nil && len(rest) == 0
}

// supportsDeviceRequest says whether the agent can submit this request.
func (h Host) supportsDeviceRequest(der []byte) bool {
	if !h.SupportsDeviceEnrollment() {
		return false
	}
	if h.SupportsWindowsRequest() {
		return true
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return false
	}
	// The profile already checked that a name-value attribute asks only
	// for a validity period. The same identifier in a value has no effect.
	attributes, ok := DeviceRequestAttributes(csr)
	return ok && !slices.ContainsFunc(attributes, func(a DeviceRequestAttribute) bool {
		return a.ID.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 1})
	})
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
