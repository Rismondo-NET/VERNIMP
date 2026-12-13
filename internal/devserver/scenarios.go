package devserver

import (
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

const (
	headerTimeout = 10 * time.Second
	closeTimeout  = 5 * time.Second
)

// scenario is one named way for the doubles to misbehave. Posting a scenario
// replaces the previous one: "healthy" clears everything.
type scenario struct {
	does   string
	device fortiosdouble.Faults
	ca     *pebbletest.Fault
	// otherDevice makes the device say it is another unit, as when a replacement
	// takes over the address. Every other scenario puts the first identity back.
	otherDevice bool
}

// replacementSerial is what a device that took over the address calls itself.
const replacementSerial = "FGT60FTKREPLACEMENT"

var scenarios = map[string]scenario{
	"healthy": {does: "The device and the CA behave."},
	"stale-listeners": {
		does:   "Import and bind succeed, but the device keeps serving the old certificate. The live check fails.",
		device: fortiosdouble.Faults{StaleListeners: true},
	},
	"bind-fails": {
		does:   "The device refuses to select the new certificate (HTTP 500) and changes nothing.",
		device: fortiosdouble.Faults{BindFails: true},
	},
	"rollback-fails": {
		does:   "The first selection works, every later one fails: a restore after a failed check cannot be applied.",
		device: fortiosdouble.Faults{StaleListeners: true, FailBindsAfter: 1},
	},
	"rolled-back-verified": {
		does:   "The device keeps serving the old certificate after a delivery, so the live check fails; the previous selection is put back and the check after it passes. A warning, not a failure.",
		device: fortiosdouble.Faults{StaleListeners: true},
	},
	"rolled-back-unverified": {
		does:   "Like rolled-back-verified, for a consumer with a second binding that names no endpoint (a SAML entry): the restore of that place cannot be proved by a probe, so the rollback ends unverified.",
		device: fortiosdouble.Faults{StaleListeners: true},
	},
	"other-device": {
		does:        "The address answers as another device (another serial number) than the one the connection profile recorded. A delivery stops with nothing written and the alert says so.",
		otherDevice: true,
	},
	"credential-rejected": {
		does:   "The device answers every call with 401.",
		device: fortiosdouble.Faults{Status: 401},
	},
	"device-rate-limited": {
		does:   "The device answers every call with 429 and Retry-After 30.",
		device: fortiosdouble.Faults{Status: 429, RetryAfter: "30"},
	},
	"connection-drops": {
		does:   "The device applies a change and closes the connection without answering: the outcome is unknown.",
		device: fortiosdouble.Faults{DropAfterApply: true},
	},
	"leaf-only": {
		does:   "The device serves the leaf without the intermediate: the chain is incomplete.",
		device: fortiosdouble.Faults{LeafOnly: true},
	},
	"ca-rate-limited": {
		does: "The CA answers the next two orders with 429 and Retry-After 5.",
		ca:   &pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRateLimited, Times: 2, RetryAfter: "5"},
	},
}

func scenarioNames() []string {
	var out []string
	for name := range scenarios {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
