package cause

const IssuanceAddressRefused = "issuance_address_refused"

func init() {
	registerSentence(IssuanceAddressRefused, func(c Cause, _ bool) string {
		service := "CA"
		if text(c.Evidence, "dnsProfileId") != "" {
			service = "DNS provider"
		}
		reason := "the destination is outside the permitted scope"
		switch text(c.Evidence, "reason") {
		case "loopback":
			reason = "the profile does not allow a loopback address"
		case "lab_networks":
			reason = "an address is outside the installed lab networks"
		case "public_only":
			reason = "this profile requires public addresses and an address is private or loopback"
		case "private_only":
			reason = "the lab profile requires private addresses"
		case "private_directory":
			reason = "an address does not match the configured private directory IP"
		case "private_configuration":
			reason = "the saved CA profile does not match the server’s private ACME configuration"
		case "blocked":
			reason = "the address is in a range VERNIMP cannot contact"
		}
		return "VERNIMP blocked the request to the " + service + " before sending it because " + reason + "."
	})
}
