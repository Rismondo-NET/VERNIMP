package cause

const (
	ConsumerEnvironmentMismatch        = "consumer_environment_mismatch"
	ConnectionChanged                  = "connection_changed"
	ConnectionInUseByHigherEnvironment = "connection_in_use_by_higher_environment"
)

// Why the device address policy refused the management host of a connection.
// The evidence is the environment only: never the addresses the name resolved
// to, the configured lists or what a resolver said.
const (
	DeviceNameUnresolved            = "device_name_unresolved"
	DeviceAddressesNotConfigured    = "device_addresses_not_configured"
	DeviceAddressOutsideEnvironment = "device_address_outside_environment"
	DeviceAddressPartlyOutside      = "device_address_partly_outside"
	DeviceAddressNotPrivate         = "device_address_not_private"
	DeviceAddressLoopback           = "device_address_loopback"
	DeviceAddressBlocked            = "device_address_blocked"
)

// DeviceAddressCodes are the refusals of a management host, in a stable order.
var DeviceAddressCodes = []string{DeviceNameUnresolved, DeviceAddressesNotConfigured, DeviceAddressOutsideEnvironment,
	DeviceAddressPartlyOutside, DeviceAddressNotPrivate, DeviceAddressLoopback, DeviceAddressBlocked}

// IsDeviceAddress says whether code is a refusal of a management host.
func IsDeviceAddress(code string) bool {
	for _, c := range DeviceAddressCodes {
		if c == code {
			return true
		}
	}
	return false
}

func environmentWord(c Cause) string {
	switch e := text(c.Evidence, "environment"); e {
	case "lab", "staging", "production":
		return e
	}
	return "this"
}

func init() {
	registerFixedSentences(map[string]string{
		ConsumerEnvironmentMismatch:        "The consumer takes its connection's environment.",
		ConnectionChanged:                  "The connection's environment changed while you were editing it. Reload the connection and try again.",
		ConnectionInUseByHigherEnvironment: "A certificate bound through this connection uses a higher environment. Choose an environment that covers the certificate.",
		DeviceNameUnresolved:               "The management host did not resolve to an address on the VERNIMP server, so nothing was sent to the device.",
		DeviceAddressNotPrivate:            "The management host resolves to a public address and lab devices must use private addresses, so nothing was sent to the device.",
		DeviceAddressBlocked:               "The management host resolves to an address VERNIMP never contacts, such as a link-local, multicast, shared or platform address, so nothing was sent to the device.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		DeviceAddressesNotConfigured: func(c Cause, _ bool) string {
			return "No device addresses are configured for the " + environmentWord(c) + " environment, so VERNIMP contacts none of its devices and nothing was sent to the device."
		},
		DeviceAddressOutsideEnvironment: func(c Cause, _ bool) string {
			return "The management host resolves to an address outside the device addresses configured for the " + environmentWord(c) + " environment, so nothing was sent to the device."
		},
		DeviceAddressPartlyOutside: func(c Cause, _ bool) string {
			return "The management host resolves to more than one address and at least one of them is outside the device addresses configured for the " + environmentWord(c) + " environment. Every address must be inside, so nothing was sent to the device."
		},
		DeviceAddressLoopback: func(c Cause, _ bool) string {
			if environmentWord(c) == "lab" {
				return "The management host resolves to this server itself. Nothing was sent to the device. To use a loopback address in the lab, include it in the lab device addresses and allow loopback on this connection."
			}
			return "The management host resolves to this server itself, which only a lab connection may use, so nothing was sent to the device."
		},
	})
}
